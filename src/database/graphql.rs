use std::{
    cmp::Ordering as CmpOrdering,
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_graphql::{
    Context, EmptyMutation, EmptySubscription, Enum, ID, InputObject, MaybeUndefined, Object,
    SimpleObject,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query as QueryParams, State},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::TryStreamExt;
use serde::Deserialize;
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard, Semaphore};
use tokio_postgres::{NoTls, Row, types::ToSql};

use super::BlockStore;
use crate::tag_index::{
    PlacementKey, TagCursor, TagFilterGroup, TagIndexHandle, TagMatch, TagQuery, TagSortOrder,
};

const MAX_PAGE: usize = 1000;
const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 100 * 1024;
const MAX_BATCH_SIZE: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
type Schema = async_graphql::Schema<QueryRoot, EmptyMutation, EmptySubscription>;
type GqlResult<T> = async_graphql::Result<T>;

struct Service {
    schema: Schema,
    source: Option<Arc<BlockStore>>,
    tag_search_enabled: bool,
    filter_indexes_enabled: bool,
    tag_index: Option<Arc<TagIndexHandle>>,
    permits: Semaphore,
}

pub(crate) fn router<S: Clone + Send + Sync + 'static>(
    source: Option<Arc<BlockStore>>,
) -> anyhow::Result<Router<S>> {
    let tag_search_enabled = std::env::var("AR_IO_GRAPHQL_TAG_SEARCH")
        .as_deref()
        .unwrap_or("true")
        .parse::<bool>()
        .map_err(|error| anyhow::anyhow!("invalid AR_IO_GRAPHQL_TAG_SEARCH: {error}"))?;
    let filter_indexes_enabled = std::env::var("AR_IO_GRAPHQL_FILTER_INDEXES")
        .as_deref()
        .unwrap_or("false")
        .parse::<bool>()
        .map_err(|error| anyhow::anyhow!("invalid AR_IO_GRAPHQL_FILTER_INDEXES: {error}"))?;
    let tag_index = if tag_search_enabled {
        TagIndexHandle::from_env()
    } else {
        None
    };
    let service = Arc::new(Service {
        schema: schema(),
        source,
        tag_search_enabled,
        filter_indexes_enabled,
        tag_index,
        permits: Semaphore::new(4),
    });
    Ok(Router::new()
        .route("/graphql", get(get_query).post(post_query))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(|request, next: Next| async move {
            let mut response = next.run(request).await;
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }))
        .with_state(service))
}

fn schema() -> Schema {
    Schema::build(QueryRoot, EmptyMutation, EmptySubscription)
        .limit_depth(16)
        .limit_recursive_depth(32)
        .limit_complexity(20_000)
        .finish()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetQuery {
    query: String,
    operation_name: Option<String>,
    variables: Option<String>,
}

async fn get_query(
    State(service): State<Arc<Service>>,
    QueryParams(input): QueryParams<GetQuery>,
) -> Response {
    if input.query.len() + input.variables.as_ref().map_or(0, String::len) > MAX_BODY_BYTES {
        return failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "GraphQL request exceeds size limit",
        );
    }
    let mut request = async_graphql::Request::new(input.query);
    if let Some(name) = input.operation_name {
        request = request.operation_name(name);
    }
    if let Some(variables) = input.variables {
        let Ok(value @ serde_json::Value::Object(_)) = serde_json::from_str(&variables) else {
            return failure(
                StatusCode::BAD_REQUEST,
                "GraphQL variables must be a JSON object",
            );
        };
        request = request.variables(async_graphql::Variables::from_json(value));
    }
    execute(service, request).await
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PostBody {
    Single(async_graphql::Request),
    Batch(Vec<async_graphql::Request>),
}

async fn post_query(
    State(service): State<Arc<Service>>,
    input: Result<Json<PostBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    match input {
        Ok(Json(PostBody::Single(request))) => execute(service, request).await,
        Ok(Json(PostBody::Batch(requests))) => execute_batch(service, requests).await,
        Err(error) => failure(
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            },
            "Invalid GraphQL JSON request",
        ),
    }
}

fn failure(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"errors": [{"message": message}]})),
    )
        .into_response()
}

async fn execute(service: Arc<Service>, request: async_graphql::Request) -> Response {
    let Ok(_permit) = service.permits.try_acquire() else {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "GraphQL request capacity exhausted",
        );
    };
    let db = Arc::new(RequestDb::from_service(&service));
    match tokio::time::timeout(REQUEST_TIMEOUT, service.schema.execute(request.data(db))).await {
        Ok(response) => {
            let status = if !response.errors.is_empty()
                && response.errors.iter().all(|error| error.path.is_empty())
            {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::OK
            };
            (status, Json(response)).into_response()
        }
        Err(_) => failure(StatusCode::GATEWAY_TIMEOUT, "GraphQL request timed out"),
    }
}

async fn execute_batch(service: Arc<Service>, requests: Vec<async_graphql::Request>) -> Response {
    if requests.is_empty() {
        return failure(StatusCode::BAD_REQUEST, "GraphQL batch must not be empty");
    }
    if requests.len() > MAX_BATCH_SIZE {
        return failure(StatusCode::BAD_REQUEST, "GraphQL batch exceeds limit");
    }
    let Ok(_permit) = service.permits.try_acquire() else {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "GraphQL request capacity exhausted",
        );
    };
    let db = Arc::new(RequestDb::from_service(&service));
    let responses = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let mut responses = Vec::with_capacity(requests.len());
        for request in requests {
            responses.push(service.schema.execute(request.data(db.clone())).await);
        }
        responses
    })
    .await;
    match responses {
        Ok(responses) => (StatusCode::OK, Json(responses)).into_response(),
        Err(_) => failure(StatusCode::GATEWAY_TIMEOUT, "GraphQL request timed out"),
    }
}

struct RequestDb {
    source: Option<Arc<BlockStore>>,
    tag_search_enabled: bool,
    filter_indexes_enabled: bool,
    tag_index: Option<Arc<TagIndexHandle>>,
    connection: Mutex<Option<BlockStore>>,
    remaining_bytes: AtomicUsize,
}

impl RequestDb {
    fn from_service(service: &Service) -> Self {
        Self {
            source: service.source.clone(),
            tag_search_enabled: service.tag_search_enabled,
            filter_indexes_enabled: service.filter_indexes_enabled,
            tag_index: service.tag_index.clone(),
            connection: Mutex::new(None),
            remaining_bytes: AtomicUsize::new(MAX_RESULT_BYTES),
        }
    }
    fn consume(&self, bytes: usize) -> GqlResult<()> {
        self.remaining_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(bytes)
            })
            .map(|_| ())
            .map_err(|_| async_graphql::Error::new("GraphQL result exceeds size limit"))
    }

    async fn store(&self) -> GqlResult<MappedMutexGuard<'_, BlockStore>> {
        let mut guard = self.connection.lock().await;
        if guard.is_none() {
            let source = self
                .source
                .as_ref()
                .ok_or_else(|| async_graphql::Error::new("GraphQL requires an indexed database"))?;
            let store = source.reconnect().await.map_err(database_error)?;
            store
                .client
                .batch_execute(
                    "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
                 SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='1s';
                 SET LOCAL work_mem='16MB'; SET LOCAL max_parallel_workers_per_gather=0;",
                )
                .await
                .map_err(database_error)?;
            if self.filter_indexes_enabled {
                store
                    .require_graphql_indexes()
                    .await
                    .map_err(database_error)?;
            }
            *guard = Some(store);
        }
        Ok(MutexGuard::map(guard, |store| store.as_mut().unwrap()))
    }
}

impl Drop for RequestDb {
    fn drop(&mut self) {
        if let Some(store) = self.connection.get_mut() {
            let cancel = store.client.cancel_token();
            tokio::spawn(async move {
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), cancel.cancel_query(NoTls)).await;
            });
        }
    }
}

fn database_error(error: impl std::fmt::Display) -> async_graphql::Error {
    eprintln!("GraphQL database query failed: {error}");
    async_graphql::Error::new("GraphQL database query failed")
}

#[derive(Enum, Copy, Clone, Eq, PartialEq, Default)]
#[graphql(name = "SortOrder")]
enum SortOrder {
    HeightAsc,
    #[default]
    HeightDesc,
}

impl SortOrder {
    fn sql(self) -> &'static str {
        if self == Self::HeightAsc {
            "ASC"
        } else {
            "DESC"
        }
    }
    fn comparison(self) -> &'static str {
        if self == Self::HeightAsc { ">" } else { "<" }
    }
}

#[derive(Enum, Copy, Clone, Eq, PartialEq, Default)]
enum TagOperator {
    #[default]
    Eq,
}

#[derive(InputObject)]
struct TagFilter {
    name: String,
    values: Vec<String>,
    #[graphql(default_with = "Some(TagOperator::Eq)")]
    op: Option<TagOperator>,
}

#[derive(InputObject, Default)]
struct BlockFilter {
    min: Option<i32>,
    max: Option<i32>,
}

#[derive(SimpleObject)]
struct PageInfo {
    has_next_page: bool,
}
#[derive(SimpleObject)]
struct TransactionConnection {
    page_info: PageInfo,
    edges: Vec<TransactionEdge>,
}
#[derive(SimpleObject)]
struct TransactionEdge {
    cursor: String,
    node: Transaction,
}
#[derive(SimpleObject)]
struct BlockConnection {
    page_info: PageInfo,
    edges: Vec<BlockEdge>,
}
#[derive(SimpleObject)]
struct BlockEdge {
    cursor: String,
    node: Block,
}
#[derive(SimpleObject, Clone)]
struct Block {
    id: ID,
    timestamp: i32,
    height: i32,
    previous: ID,
}
#[derive(SimpleObject)]
struct Tag {
    name: String,
    value: String,
}
#[derive(SimpleObject)]
struct Amount {
    winston: String,
    ar: String,
}
#[derive(SimpleObject)]
struct MetaData {
    size: String,
    r#type: Option<String>,
}
#[derive(SimpleObject)]
struct Parent {
    id: ID,
}
#[derive(SimpleObject)]
struct Bundle {
    id: ID,
}
struct Owner {
    address: String,
    key: Option<String>,
}
impl Owner {
    fn key_value(&self) -> &str {
        self.key.as_deref().unwrap_or("<not-found>")
    }
}
#[Object]
impl Owner {
    async fn address(&self) -> &str {
        &self.address
    }
    async fn key(&self) -> &str {
        self.key_value()
    }
}
#[derive(SimpleObject)]
struct Transaction {
    id: ID,
    anchor: Option<String>,
    signature: String,
    signature_type: Option<i32>,
    recipient: String,
    owner: Owner,
    fee: Amount,
    quantity: Amount,
    data: MetaData,
    tags: Vec<Tag>,
    block: Option<Block>,
    #[graphql(deprecation = "Use `bundledIn`")]
    parent: Option<Parent>,
    bundled_in: Option<Bundle>,
}

struct QueryRoot;

#[Object(name = "Query")]
impl QueryRoot {
    async fn transaction(&self, ctx: &Context<'_>, id: ID) -> GqlResult<Option<Transaction>> {
        let page = transactions(
            ctx,
            TransactionFilter {
                ids: vec![id],
                first: 1,
                ..Default::default()
            },
            ctx.look_ahead().field("tags").exists(),
        )
        .await?;
        Ok(page.edges.into_iter().next().map(|edge| edge.node))
    }

    #[allow(clippy::too_many_arguments)]
    #[graphql(complexity = "first.unwrap_or(10).clamp(1, 1000) as usize * child_complexity + 1")]
    async fn transactions(
        &self,
        ctx: &Context<'_>,
        ids: Option<Vec<ID>>,
        owners: Option<Vec<String>>,
        recipients: Option<Vec<String>>,
        tags: Option<Vec<TagFilter>>,
        bundled_in: MaybeUndefined<Vec<ID>>,
        block: Option<BlockFilter>,
        #[graphql(default = 10)] first: Option<i32>,
        after: Option<String>,
        #[graphql(default_with = "Some(SortOrder::HeightDesc)")] sort: Option<SortOrder>,
        #[graphql(deprecation = "Use `bundledIn`")] parent: MaybeUndefined<Vec<ID>>,
    ) -> GqlResult<TransactionConnection> {
        let bundled_in = if matches!(bundled_in, MaybeUndefined::Undefined) {
            parent
        } else {
            bundled_in
        };
        transactions(
            ctx,
            TransactionFilter {
                ids: ids.unwrap_or_default(),
                owners: owners.unwrap_or_default(),
                recipients: recipients.unwrap_or_default(),
                tags: tags.unwrap_or_default(),
                bundled_in,
                block: block.unwrap_or_default(),
                first: page_size(first),
                after,
                sort: sort.unwrap_or_default(),
            },
            ctx.look_ahead()
                .field("edges")
                .field("node")
                .field("tags")
                .exists(),
        )
        .await
    }

    async fn block(&self, ctx: &Context<'_>, id: String) -> GqlResult<Option<Block>> {
        let page = blocks(
            ctx,
            vec![ID(id)],
            BlockFilter::default(),
            1,
            None,
            SortOrder::HeightDesc,
        )
        .await?;
        Ok(page.edges.into_iter().next().map(|edge| edge.node))
    }

    #[graphql(complexity = "first.unwrap_or(10).clamp(1, 1000) as usize * child_complexity + 1")]
    async fn blocks(
        &self,
        ctx: &Context<'_>,
        ids: Option<Vec<ID>>,
        height: Option<BlockFilter>,
        #[graphql(default = 10)] first: Option<i32>,
        after: Option<String>,
        #[graphql(default_with = "Some(SortOrder::HeightDesc)")] sort: Option<SortOrder>,
    ) -> GqlResult<BlockConnection> {
        blocks(
            ctx,
            ids.unwrap_or_default(),
            height.unwrap_or_default(),
            page_size(first),
            after,
            sort.unwrap_or_default(),
        )
        .await
    }
}

fn page_size(first: Option<i32>) -> usize {
    (first.unwrap_or(10).max(1) as usize).min(MAX_PAGE)
}

#[derive(Default)]
struct TransactionFilter {
    ids: Vec<ID>,
    owners: Vec<String>,
    recipients: Vec<String>,
    tags: Vec<TagFilter>,
    bundled_in: MaybeUndefined<Vec<ID>>,
    block: BlockFilter,
    first: usize,
    after: Option<String>,
    sort: SortOrder,
}

enum BundledInFilter {
    Undefined,
    Null,
    Parents(Vec<Vec<u8>>),
}

struct Sql {
    text: String,
    parameters: Vec<Box<dyn ToSql + Sync + Send>>,
}
impl Sql {
    fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            parameters: Vec::new(),
        }
    }
    fn bind(&mut self, value: impl ToSql + Sync + Send + 'static) -> String {
        self.parameters.push(Box::new(value));
        format!("${}", self.parameters.len())
    }
    fn filter(&mut self, clause: impl AsRef<str>) {
        self.text.push_str(" AND ");
        self.text.push_str(clause.as_ref());
    }
    fn params(&self) -> Vec<&(dyn ToSql + Sync)> {
        self.parameters
            .iter()
            .map(|v| &**v as &(dyn ToSql + Sync))
            .collect()
    }
    fn heights(&mut self, column: &str, bounds: BlockFilter) {
        if let Some(min) = bounds.min.filter(|v| *v >= 0) {
            let p = self.bind(i64::from(min));
            self.filter(format!("{column}>={p}"));
        }
        if let Some(max) = bounds.max.filter(|v| *v >= 0) {
            let p = self.bind(i64::from(max));
            self.filter(format!("{column}<={p}"));
        }
    }
}

fn decode_list(values: impl IntoIterator<Item = impl AsRef<str>>) -> GqlResult<Vec<Vec<u8>>> {
    let mut result = Vec::new();
    for value in values {
        if result.len() == 1000 {
            return Err("Filter exceeds 1000 values".into());
        }
        result.push(
            URL_SAFE_NO_PAD
                .decode(value.as_ref().trim_end_matches('='))
                .map_err(|_| async_graphql::Error::new("Invalid base64url filter value"))?,
        );
    }
    Ok(result)
}

fn decode_cursor(cursor: &str) -> GqlResult<serde_json::Value> {
    if cursor.len() > 1024 {
        return Err("Invalid cursor".into());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor.trim_end_matches('='))
        .map_err(|_| async_graphql::Error::new("Invalid cursor"))?;
    serde_json::from_slice(&bytes).map_err(|_| async_graphql::Error::new("Invalid cursor"))
}
fn encode_cursor(value: serde_json::Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

enum TransactionCursorValue {
    Pending,
    Canonical(TagCursor),
}

fn parse_transaction_cursor(cursor: &str) -> GqlResult<TransactionCursorValue> {
    let value = decode_cursor(cursor)?;
    let fields = value
        .as_array()
        .filter(|v| v.len() == 5)
        .ok_or_else(|| async_graphql::Error::new("Invalid transaction cursor"))?;
    let id = fields[3]
        .as_str()
        .ok_or_else(|| async_graphql::Error::new("Invalid transaction cursor"))?;
    let id = crate::decode_fixed::<32>(id, "cursor ID")
        .map_err(|_| async_graphql::Error::new("Invalid transaction cursor"))?;
    let kind = fields[2]
        .as_bool()
        .ok_or_else(|| async_graphql::Error::new("Invalid transaction cursor"))?;
    if !fields[4].is_null() && fields[4].as_i64().filter(|v| *v >= 0).is_none() {
        return Err("Invalid transaction cursor".into());
    }
    if fields[0].is_null() && fields[1].is_null() && fields[4].as_i64().is_some() {
        // This index contains verified canonical placements. A pending cursor sorts above them.
        return Ok(TransactionCursorValue::Pending);
    }
    let height = fields[0]
        .as_i64()
        .filter(|v| *v >= 0)
        .ok_or_else(|| async_graphql::Error::new("Invalid transaction cursor"))?;
    let position = fields[1]
        .as_i64()
        .and_then(|v| i32::try_from(v).ok())
        .filter(|v| *v >= 0)
        .ok_or_else(|| async_graphql::Error::new("Invalid transaction cursor"))?;
    Ok(TransactionCursorValue::Canonical(TagCursor {
        block_height: height,
        position,
        kind: i16::from(kind),
        id,
    }))
}

fn bind_transaction_cursor(
    sql: &mut Sql,
    cursor: &TransactionCursorValue,
    sort: SortOrder,
) -> GqlResult<()> {
    let TransactionCursorValue::Canonical(cursor) = cursor else {
        if sort == SortOrder::HeightAsc {
            sql.filter("false");
        }
        return Ok(());
    };
    let h = sql.bind(cursor.block_height);
    let p = sql.bind(cursor.position);
    let k = sql.bind(cursor.kind);
    let id = sql.bind(cursor.id.to_vec());
    sql.filter(format!(
        "(p.block_height,p.position,p.kind,p.id) {} ({h},{p},{k},{id})",
        sort.comparison()
    ));
    Ok(())
}

async fn transactions(
    ctx: &Context<'_>,
    filter: TransactionFilter,
    include_tags: bool,
) -> GqlResult<TransactionConnection> {
    if filter.tags.len() > 128 {
        return Err("Filter exceeds 128 tags".into());
    }
    if filter.tags.iter().any(|tag| tag.values.len() > 1000) {
        return Err("Tag filter exceeds 1000 values".into());
    }
    let owner_bytes = decode_list(&filter.owners)?;
    let mut recipients = decode_list(&filter.recipients)?;
    recipients.sort_unstable();
    recipients.dedup();
    let empty_recipient = recipients.first().is_some_and(Vec::is_empty);
    let nonempty_recipient = recipients.iter().any(|value| !value.is_empty());
    let recipients = if recipients.is_empty() {
        None
    } else {
        Some(recipients)
    };
    let bundled_in = match &filter.bundled_in {
        MaybeUndefined::Undefined => BundledInFilter::Undefined,
        MaybeUndefined::Null => BundledInFilter::Null,
        MaybeUndefined::Value(ids) => BundledInFilter::Parents(decode_list(ids)?),
    };
    let cursor = filter
        .after
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(parse_transaction_cursor)
        .transpose()?;
    let request_db = ctx.data::<Arc<RequestDb>>()?;
    if !request_db.tag_search_enabled && !filter.tags.is_empty() {
        return Err("Tag filtering is temporarily unavailable".into());
    }
    let store = request_db.store().await?;
    let owners = if owner_bytes.is_empty() {
        None
    } else {
        let resolved = store
            .client
            .query(
                "SELECT DISTINCT address FROM public.owners
             WHERE address=ANY($1::bytea[]) OR public_key=ANY($1::bytea[])",
                &[&owner_bytes],
            )
            .await
            .map_err(database_error)?;
        if resolved.is_empty() {
            return Ok(empty_transaction_connection());
        }
        let addresses: Vec<Vec<u8>> = resolved.iter().map(|row| row.get(0)).collect();
        Some(addresses)
    };
    if filter.ids.is_empty()
        && !filter.tags.is_empty()
        && request_db.tag_search_enabled
        && let Some(handle) = &request_db.tag_index
        && let Some(connection) = transactions_with_tag_index(
            request_db,
            &store,
            &filter,
            include_tags,
            owners.as_deref(),
            recipients.as_deref(),
            &bundled_in,
            cursor.as_ref(),
            handle,
        )
        .await?
    {
        return Ok(connection);
    }
    let mut sql = Sql::new(
        "SELECT p.object_key,p.block_height,p.position,p.kind,p.id,p.location_key FROM public.canonical_placements p
         JOIN public.objects o ON o.key=p.object_key
         WHERE o.metadata_complete AND (SELECT b.timestamp IS NOT NULL
             FROM public.canonical_blocks c JOIN public.blocks b
             ON b.height=c.height AND b.hash=c.block_hash
             WHERE c.height=p.block_height) IS TRUE",
    );
    // Keep selective request constraints ahead of global tag matching.
    let tag_first = filter.ids.is_empty()
        && owners.is_none()
        && recipients.is_none()
        && filter.block.min.is_none()
        && filter.block.max.is_none()
        && matches!(bundled_in, BundledInFilter::Undefined)
        && filter.tags.len() > 1;
    let (tag_query_start, tag_query_end) = if filter.ids.is_empty() {
        ("EXISTS (", ")")
    } else {
        ("(", " LIMIT 1) IS TRUE")
    };
    if !filter.ids.is_empty() {
        let ids = decode_list(&filter.ids)?;
        let prefixes: Vec<i64> = ids
            .iter()
            .filter_map(|id| id.get(..8))
            .map(|v| i64::from_be_bytes(v.try_into().unwrap()))
            .collect();
        let prefixes = sql.bind(prefixes);
        let ids = sql.bind(ids);
        sql.filter(format!(
            "public.object_id_prefix(o.id)=ANY({prefixes}::bigint[]) AND o.id=ANY({ids}::bytea[])"
        ));
    }
    let owners = if let Some(addresses) = owners {
        let values = sql.bind(addresses);
        sql.filter(format!("o.owner_address=ANY({values}::bytea[])"));
        Some(values)
    } else {
        None
    };
    let recipients = if let Some(recipients) = recipients {
        let values = sql.bind(recipients);
        sql.filter(format!("o.target=ANY({values}::bytea[])"));
        Some(values)
    } else {
        None
    };
    match bundled_in {
        BundledInFilter::Undefined => {}
        BundledInFilter::Null => sql.filter("p.kind=0"),
        BundledInFilter::Parents(ids) => {
            let ids = sql.bind(ids);
            sql.filter(format!("p.kind=1 AND EXISTS (
                SELECT 1 FROM public.item_locations l JOIN public.objects parent ON parent.key=l.parent_key
                WHERE l.key=p.location_key AND parent.id=ANY({ids}::bytea[]))"));
        }
    }
    sql.heights("p.block_height", filter.block);
    if let Some(cursor) = cursor.as_ref() {
        bind_transaction_cursor(&mut sql, cursor, filter.sort)?;
    }
    if tag_first {
        let mut groups = Vec::with_capacity(filter.tags.len());
        for tag in &filter.tags {
            let name = tag.name.as_bytes();
            let values: Vec<_> = tag.values.iter().map(|value| value.as_bytes()).collect();
            let rows = store
                .client
                .query(
                    "SELECT n.key,v.key FROM public.tag_names n
                 CROSS JOIN unnest($2::bytea[]) wanted(value)
                 JOIN public.tag_values v ON public.object_id_prefix(sha256(v.value))=
                    public.object_id_prefix(sha256(wanted.value))
                    AND v.value=wanted.value
                 WHERE sha256(n.value)=sha256($1::bytea) AND n.value=$1",
                    &[&name, &values],
                )
                .await
                .map_err(database_error)?;
            let Some(first) = rows.first() else {
                return Ok(TransactionConnection {
                    page_info: PageInfo {
                        has_next_page: false,
                    },
                    edges: Vec::new(),
                });
            };
            let name_key: i64 = first.get(0);
            let mut value_keys: Vec<i64> = rows.iter().map(|row| row.get(1)).collect();
            value_keys.sort_unstable();
            value_keys.dedup();
            groups.push((name_key, value_keys));
        }
        groups.sort_unstable();
        groups.dedup();
        let intersect = groups.len() > 1;
        let mut candidates = String::new();
        for (index, (name, values)) in groups.into_iter().enumerate() {
            let alias = if index == 0 { "t" } else { "matching" };
            let name = sql.bind(name);
            let values = sql.bind(values);
            let predicate =
                format!("{alias}.name_key={name} AND {alias}.value_key=ANY({values}::bigint[])");
            if !intersect {
                sql.filter(format!(
                    "EXISTS (SELECT true FROM public.read_object_tags(o.key) t WHERE {predicate})"
                ));
            } else if index == 0 {
                candidates = format!(
                    "SELECT DISTINCT p.object_key FROM public.object_tags p
                     CROSS JOIN LATERAL public.decode_tag_refs(p.refs) t WHERE {predicate}"
                );
            } else {
                candidates.push_str(&format!(
                    " AND EXISTS (SELECT true FROM public.read_object_tags(p.object_key) matching
                        WHERE {predicate})"
                ));
            }
        }
        if intersect {
            sql.text.insert_str(
                0,
                &format!("WITH matched_tags AS MATERIALIZED ({candidates}) "),
            );
            sql.filter("o.key IN (SELECT object_key FROM matched_tags)");
        }
    } else {
        for tag in filter.tags {
            let _ = tag.op;
            let name = sql.bind(tag.name.into_bytes());
            let values = sql.bind(
                tag.values
                    .into_iter()
                    .map(String::into_bytes)
                    .collect::<Vec<_>>(),
            );
            sql.filter(format!(
                "{tag_query_start} SELECT true FROM public.read_object_tags(o.key) t
                 WHERE t.name_key IN (SELECT key FROM public.tag_names
                    WHERE sha256(value)=sha256({name}::bytea) AND value={name})
                 AND t.value_key IN (SELECT v.key FROM unnest({values}::bytea[]) wanted(value)
                    JOIN public.tag_values v ON public.object_id_prefix(sha256(v.value))=
                       public.object_id_prefix(sha256(wanted.value))
                    AND v.value=wanted.value){tag_query_end}"
            ));
        }
    }
    let direction = filter.sort.sql();
    let limit = sql.bind((filter.first + 1) as i64);
    let order = format!(
        "p.block_height {direction},p.position {direction},p.kind {direction},p.id {direction}"
    );
    let base = std::mem::take(&mut sql.text);
    let page = if request_db.filter_indexes_enabled
        && filter.ids.is_empty()
        && (owners.is_some() || recipients.is_some())
    {
        let (column, full_column, values, empty, nonempty) = if let Some(values) = owners {
            ("owner_filter", "owner_address", values, false, true)
        } else {
            (
                "recipient_filter",
                "target",
                recipients.unwrap(),
                empty_recipient,
                nonempty_recipient,
            )
        };
        let mut branches = Vec::with_capacity(2);
        if nonempty {
            let wanted = if full_column == "target" {
                format!(
                    "SELECT value FROM unnest({values}::bytea[]) v(value) WHERE value<>''::bytea"
                )
            } else {
                format!("SELECT value FROM unnest({values}::bytea[]) v(value)")
            };
            branches.push(format!(
                "SELECT candidate.* FROM ({wanted}) wanted
                 CROSS JOIN LATERAL ({base} AND p.{column}=public.graphql_filter(wanted.value)
                     AND o.{full_column}=wanted.value ORDER BY {order} LIMIT {limit}) candidate"
            ));
        }
        if empty {
            branches.push(format!(
                "SELECT candidate.* FROM ({base} AND o.target=''::bytea
                 ORDER BY {order} LIMIT {limit}) candidate"
            ));
        }
        format!(
            "SELECT p.* FROM ({}) p ORDER BY {order} LIMIT {limit}",
            branches.join(" UNION ALL ")
        )
    } else {
        format!("{base} ORDER BY {order} LIMIT {limit}")
    };
    sql.text = format!(
        "WITH page AS MATERIALIZED ({page})
         SELECT o.key,o.id,o.anchor,o.signature,o.signature_type,o.target,o.owner_address,w.public_key,
                coalesce(o.reward,0)::text AS fee,coalesce(o.quantity,0)::text AS quantity,
                o.data_size::text AS data_size,o.content_type,o.indexed_at,
                p.block_height,p.position,p.kind,b.hash,b.timestamp,b.previous_hash,parent.id AS parent_id
         FROM page p JOIN public.objects o ON o.key=p.object_key
         JOIN public.canonical_blocks c ON c.height=p.block_height
         JOIN public.blocks b ON b.height=c.height AND b.hash=c.block_hash
         JOIN public.owners w ON w.address=o.owner_address
         LEFT JOIN public.item_locations l ON l.key=p.location_key
         LEFT JOIN public.objects parent ON parent.key=l.parent_key
         ORDER BY {order}"
    );
    let stream = store
        .client
        .query_raw(&sql.text, sql.params())
        .await
        .map_err(database_error)?;
    tokio::pin!(stream);
    let mut has_next_page = false;
    let mut edges = Vec::with_capacity(filter.first);
    let mut keys = Vec::with_capacity(filter.first);
    while let Some(row) = stream.try_next().await.map_err(database_error)? {
        if edges.len() == filter.first {
            has_next_page = true;
            continue;
        }
        keys.push(row.get::<_, i64>("key"));
        edges.push(transaction_edge_from_row(&row, request_db)?);
    }
    if include_tags && !keys.is_empty() {
        load_edge_tags(&store.client, &keys, &mut edges, request_db).await?;
    }
    Ok(TransactionConnection {
        page_info: PageInfo { has_next_page },
        edges,
    })
}

fn empty_transaction_connection() -> TransactionConnection {
    TransactionConnection {
        page_info: PageInfo {
            has_next_page: false,
        },
        edges: Vec::new(),
    }
}

fn transaction_edge_from_row(row: &Row, request_db: &RequestDb) -> GqlResult<TransactionEdge> {
    let id = URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>("id"));
    let height: i64 = row.get("block_height");
    let position: i32 = row.get("position");
    let kind: i16 = row.get("kind");
    let indexed_at: i64 = row.get("indexed_at");
    let parent: Option<Vec<u8>> = row.get("parent_id");
    let parent = parent.map(|v| URL_SAFE_NO_PAD.encode(v));
    let signature = URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>("signature"));
    let owner_key = row
        .get::<_, Option<Vec<u8>>>("public_key")
        .map(|v| URL_SAFE_NO_PAD.encode(v));
    let content_type: Option<String> = row.get("content_type");
    request_db.consume(
        signature.len()
            + owner_key.as_ref().map_or(0, String::len)
            + content_type.as_ref().map_or(0, String::len)
            + 1024,
    )?;
    Ok(TransactionEdge {
        cursor: encode_cursor(serde_json::json!([
            height,
            position,
            kind == 1,
            id,
            indexed_at
        ])),
        node: Transaction {
            id: ID(id),
            anchor: Some(URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>("anchor"))),
            signature,
            signature_type: Some(i32::from(row.get::<_, i16>("signature_type"))),
            recipient: URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>("target")),
            owner: Owner {
                address: URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>("owner_address")),
                key: owner_key,
            },
            fee: amount(row.get("fee")),
            quantity: amount(row.get("quantity")),
            data: MetaData {
                size: row.get("data_size"),
                r#type: content_type,
            },
            tags: Vec::new(),
            block: Some(block_from_row(row, "block_height")?),
            parent: parent.as_ref().map(|v| Parent { id: ID(v.clone()) }),
            bundled_in: parent.map(|v| Bundle { id: ID(v) }),
        },
    })
}

async fn load_edge_tags(
    client: &tokio_postgres::Client,
    keys: &[i64],
    edges: &mut [TransactionEdge],
    request_db: &RequestDb,
) -> GqlResult<()> {
    let positions: HashMap<i64, usize> = keys.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let stream = client
        .query_raw(
            "SELECT t.object_key,n.value,v.value FROM unnest($1::bigint[]) requested(key)
             CROSS JOIN LATERAL public.read_object_tags(requested.key) t
             JOIN public.tag_names n ON n.key=t.name_key JOIN public.tag_values v ON v.key=t.value_key
             ORDER BY t.object_key,t.ordinal",
            [&keys as &(dyn ToSql + Sync)],
        )
        .await
        .map_err(database_error)?;
    tokio::pin!(stream);
    while let Some(row) = stream.try_next().await.map_err(database_error)? {
        let name: Vec<u8> = row.get(1);
        let value: Vec<u8> = row.get(2);
        let name = String::from_utf8_lossy(&name).into_owned();
        let value = String::from_utf8_lossy(&value).into_owned();
        request_db.consume(name.len() + value.len() + 64)?;
        edges[positions[&row.get::<_, i64>(0)]]
            .node
            .tags
            .push(Tag { name, value });
    }
    Ok(())
}

struct MergedRow {
    placement: PlacementKey,
    row: Row,
}

fn placement_from_match(matched: &TagMatch) -> PlacementKey {
    PlacementKey {
        block_height: matched.block_height,
        position: matched.position,
        kind: matched.kind,
        id: matched.id,
    }
}

fn placement_from_row(row: &Row) -> GqlResult<PlacementKey> {
    let id: Vec<u8> = row.get("id");
    let id: [u8; 32] = id
        .try_into()
        .map_err(|_| async_graphql::Error::new("Invalid transaction id length"))?;
    Ok(PlacementKey {
        block_height: row.get("block_height"),
        position: row.get("position"),
        kind: row.get("kind"),
        id,
    })
}

async fn resolve_tag_groups(
    client: &tokio_postgres::Client,
    tags: &[TagFilter],
) -> GqlResult<Option<Vec<TagFilterGroup>>> {
    let mut groups = Vec::with_capacity(tags.len());
    for tag in tags {
        let name = tag.name.as_bytes();
        let values: Vec<Vec<u8>> = tag
            .values
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
        let rows = client
            .query(
                "SELECT n.key,v.key FROM public.tag_names n
                 CROSS JOIN unnest($2::bytea[]) wanted(value)
                 JOIN public.tag_values v ON public.object_id_prefix(sha256(v.value))=
                    public.object_id_prefix(sha256(wanted.value))
                    AND v.value=wanted.value
                 WHERE sha256(n.value)=sha256($1::bytea) AND n.value=$1",
                &[&name, &values],
            )
            .await
            .map_err(database_error)?;
        let Some(first) = rows.first() else {
            return Ok(None);
        };
        let name_key: i64 = first.get(0);
        let mut pairs: Vec<(i64, i64)> = rows
            .iter()
            .map(|row| (name_key, row.get::<_, i64>(1)))
            .collect();
        pairs.sort_unstable();
        pairs.dedup();
        if groups
            .iter()
            .any(|group: &TagFilterGroup| group.pairs == pairs)
        {
            continue;
        }
        groups.push(TagFilterGroup { pairs });
    }
    Ok(Some(groups))
}

#[allow(clippy::too_many_arguments)]
fn apply_transaction_filters(
    sql: &mut Sql,
    owners: Option<&[Vec<u8>]>,
    recipients: Option<&[Vec<u8>]>,
    bundled_in: &BundledInFilter,
    block_min: Option<i64>,
    block_max: Option<i64>,
    cursor: Option<&TransactionCursorValue>,
    sort: SortOrder,
) -> GqlResult<()> {
    if let Some(owners) = owners {
        let values = sql.bind(owners.to_vec());
        sql.filter(format!("o.owner_address=ANY({values}::bytea[])"));
    }
    if let Some(recipients) = recipients {
        let values = sql.bind(recipients.to_vec());
        sql.filter(format!("o.target=ANY({values}::bytea[])"));
    }
    match bundled_in {
        BundledInFilter::Undefined => {}
        BundledInFilter::Null => sql.filter("p.kind=0"),
        BundledInFilter::Parents(ids) => {
            let ids = sql.bind(ids.clone());
            sql.filter(format!(
                "p.kind=1 AND EXISTS (
                SELECT 1 FROM public.item_locations l JOIN public.objects parent ON parent.key=l.parent_key
                WHERE l.key=p.location_key AND parent.id=ANY({ids}::bytea[]))"
            ));
        }
    }
    if let Some(min) = block_min {
        let p = sql.bind(min);
        sql.filter(format!("p.block_height>={p}"));
    }
    if let Some(max) = block_max {
        let p = sql.bind(max);
        sql.filter(format!("p.block_height<={p}"));
    }
    if let Some(cursor) = cursor {
        bind_transaction_cursor(sql, cursor, sort)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn verify_indexed_matches(
    client: &tokio_postgres::Client,
    matches: &[TagMatch],
    owners: Option<&[Vec<u8>]>,
    recipients: Option<&[Vec<u8>]>,
    bundled_in: &BundledInFilter,
    block_min: Option<i64>,
    block_max: Option<i64>,
    sort: SortOrder,
) -> GqlResult<Vec<MergedRow>> {
    let mut sql = Sql::new(
        "SELECT o.key,o.id,o.anchor,o.signature,o.signature_type,o.target,o.owner_address,w.public_key,
                coalesce(o.reward,0)::text AS fee,coalesce(o.quantity,0)::text AS quantity,
                o.data_size::text AS data_size,o.content_type,o.indexed_at,
                p.block_height,p.position,p.kind,b.hash,b.timestamp,b.previous_hash,parent.id AS parent_id
         FROM public.canonical_placements p
         JOIN public.objects o ON o.key=p.object_key
         JOIN public.canonical_blocks c ON c.height=p.block_height
         JOIN public.blocks b ON b.height=c.height AND b.hash=c.block_hash
         JOIN public.owners w ON w.address=o.owner_address
         LEFT JOIN public.item_locations l ON l.key=p.location_key
         LEFT JOIN public.objects parent ON parent.key=l.parent_key
         WHERE o.metadata_complete AND b.timestamp IS NOT NULL",
    );
    let keys = sql.bind(
        matches
            .iter()
            .map(|matched| matched.object_key)
            .collect::<Vec<_>>(),
    );
    sql.filter(format!("p.object_key=ANY({keys}::bigint[])"));
    apply_transaction_filters(
        &mut sql, owners, recipients, bundled_in, block_min, block_max, None, sort,
    )?;
    let rows = client
        .query(&sql.text, &sql.params())
        .await
        .map_err(database_error)?;
    let mut by_key: HashMap<i64, Row> = rows
        .into_iter()
        .map(|row| (row.get::<_, i64>("key"), row))
        .collect();
    let mut verified = Vec::with_capacity(matches.len());
    for matched in matches {
        let Some(row) = by_key.remove(&matched.object_key) else {
            continue;
        };
        let height: i64 = row.get("block_height");
        let position: i32 = row.get("position");
        let kind: i16 = row.get("kind");
        let id: Vec<u8> = row.get("id");
        if height != matched.block_height
            || position != matched.position
            || kind != matched.kind
            || id.as_slice() != matched.id
        {
            continue;
        }
        verified.push(MergedRow {
            placement: placement_from_match(matched),
            row,
        });
    }
    Ok(verified)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_unindexed_tip_rows(
    client: &tokio_postgres::Client,
    filter: &TransactionFilter,
    watermark: i64,
    stable_height: i64,
    owners: Option<&[Vec<u8>]>,
    recipients: Option<&[Vec<u8>]>,
    bundled_in: &BundledInFilter,
    block_min: Option<i64>,
    block_max: Option<i64>,
    cursor: Option<&TransactionCursorValue>,
) -> GqlResult<Vec<MergedRow>> {
    let mut sql = Sql::new(
        "SELECT o.key,o.id,o.anchor,o.signature,o.signature_type,o.target,o.owner_address,w.public_key,
                coalesce(o.reward,0)::text AS fee,coalesce(o.quantity,0)::text AS quantity,
                o.data_size::text AS data_size,o.content_type,o.indexed_at,
                p.block_height,p.position,p.kind,b.hash,b.timestamp,b.previous_hash,parent.id AS parent_id
         FROM public.canonical_placements p
         JOIN public.objects o ON o.key=p.object_key
         JOIN public.canonical_blocks c ON c.height=p.block_height
         JOIN public.blocks b ON b.height=c.height AND b.hash=c.block_hash
         JOIN public.owners w ON w.address=o.owner_address
         LEFT JOIN public.item_locations l ON l.key=p.location_key
         LEFT JOIN public.objects parent ON parent.key=l.parent_key
         WHERE o.metadata_complete AND b.timestamp IS NOT NULL",
    );
    let watermark = sql.bind(watermark);
    let stable_height = sql.bind(stable_height);
    sql.filter(format!(
        "(p.object_key>{watermark} OR p.block_height>{stable_height})"
    ));
    apply_transaction_filters(
        &mut sql,
        owners,
        recipients,
        bundled_in,
        block_min,
        block_max,
        cursor,
        filter.sort,
    )?;
    for tag in &filter.tags {
        let name = sql.bind(tag.name.as_bytes().to_vec());
        let values = sql.bind(
            tag.values
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect::<Vec<_>>(),
        );
        sql.filter(format!(
            "EXISTS (SELECT true FROM public.read_object_tags(o.key) t
             WHERE t.name_key IN (SELECT key FROM public.tag_names
                WHERE sha256(value)=sha256({name}::bytea) AND value={name})
             AND t.value_key IN (SELECT v.key FROM unnest({values}::bytea[]) wanted(value)
                JOIN public.tag_values v ON public.object_id_prefix(sha256(v.value))=
                   public.object_id_prefix(sha256(wanted.value))
                AND v.value=wanted.value))"
        ));
    }
    let direction = filter.sort.sql();
    let limit = sql.bind((filter.first + 1) as i64);
    sql.text.push_str(&format!(
        " ORDER BY p.block_height {direction},p.position {direction},p.kind {direction},p.id {direction} LIMIT {limit}"
    ));
    let rows = client
        .query(&sql.text, &sql.params())
        .await
        .map_err(database_error)?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let placement = placement_from_row(&row)?;
        result.push(MergedRow { placement, row });
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
async fn transactions_with_tag_index(
    request_db: &RequestDb,
    store: &BlockStore,
    filter: &TransactionFilter,
    include_tags: bool,
    owners: Option<&[Vec<u8>]>,
    recipients: Option<&[Vec<u8>]>,
    bundled_in: &BundledInFilter,
    cursor: Option<&TransactionCursorValue>,
    handle: &Arc<TagIndexHandle>,
) -> GqlResult<Option<TransactionConnection>> {
    let index_cursor = match cursor {
        Some(TransactionCursorValue::Pending) => {
            if filter.sort == SortOrder::HeightAsc {
                return Ok(Some(empty_transaction_connection()));
            }
            None
        }
        Some(TransactionCursorValue::Canonical(cursor)) => Some(*cursor),
        None => None,
    };
    let Some(groups) = resolve_tag_groups(&store.client, &filter.tags).await? else {
        return Ok(Some(empty_transaction_connection()));
    };
    let index = match handle.load().await {
        Ok(index) => index,
        Err(error) => {
            eprintln!("GraphQL tag index load failed: {error:#}");
            return Ok(None);
        }
    };
    let watermark = index.watermark_object_key();
    let stable_height = index.stable_height();
    let block_min = filter.block.min.filter(|v| *v >= 0).map(i64::from);
    let block_max = filter.block.max.filter(|v| *v >= 0).map(i64::from);
    let tag_sort = match filter.sort {
        SortOrder::HeightAsc => TagSortOrder::HeightAsc,
        SortOrder::HeightDesc => TagSortOrder::HeightDesc,
    };
    let page_limit = filter.first + 1;
    let batch_limit = (page_limit * 4).clamp(64, 1024);
    let mut indexed_rows = Vec::new();
    let mut batch_cursor = index_cursor;
    loop {
        let query = TagQuery {
            groups: groups.clone(),
            block_min,
            block_max,
            sort: tag_sort,
            cursor: batch_cursor,
            limit: batch_limit,
        };
        let query_index = Arc::clone(&index);
        let matches = tokio::task::spawn_blocking(move || query_index.query(&query))
            .await
            .map_err(|error| {
                async_graphql::Error::new(format!("Tag index worker failed: {error}"))
            })?
            .map_err(|error| {
                eprintln!("GraphQL tag index query failed: {error:#}");
                async_graphql::Error::new("Tag index query failed")
            })?;
        if matches.is_empty() {
            break;
        }
        let last = matches[matches.len() - 1];
        batch_cursor = Some(TagCursor {
            block_height: last.block_height,
            position: last.position,
            kind: last.kind,
            id: last.id,
        });
        let verified = verify_indexed_matches(
            &store.client,
            &matches,
            owners,
            recipients,
            bundled_in,
            block_min,
            block_max,
            filter.sort,
        )
        .await?;
        indexed_rows.extend(verified);
        if indexed_rows.len() >= page_limit || matches.len() < batch_limit {
            break;
        }
    }
    let tip_rows = fetch_unindexed_tip_rows(
        &store.client,
        filter,
        watermark,
        stable_height,
        owners,
        recipients,
        bundled_in,
        block_min,
        block_max,
        cursor,
    )
    .await?;

    let ascending = filter.sort == SortOrder::HeightAsc;
    let mut merged = Vec::with_capacity(page_limit);
    let mut seen_placements = HashSet::new();
    let mut seen_keys = HashSet::new();
    let mut indexed = indexed_rows.into_iter().peekable();
    let mut tip = tip_rows.into_iter().peekable();
    while merged.len() < page_limit {
        let next = match (indexed.peek(), tip.peek()) {
            (Some(left), Some(right)) => {
                let ordering = left.placement.cmp(&right.placement);
                let take_indexed = if ascending {
                    ordering != CmpOrdering::Greater
                } else {
                    ordering != CmpOrdering::Less
                };
                if take_indexed {
                    indexed.next().unwrap()
                } else {
                    tip.next().unwrap()
                }
            }
            (Some(_), None) => indexed.next().unwrap(),
            (None, Some(_)) => tip.next().unwrap(),
            (None, None) => break,
        };
        let key: i64 = next.row.get("key");
        if !seen_placements.insert(next.placement) || !seen_keys.insert(key) {
            continue;
        }
        merged.push(next);
    }
    let has_next_page = merged.len() > filter.first;
    merged.truncate(filter.first);
    let mut edges = Vec::with_capacity(merged.len());
    let mut keys = Vec::with_capacity(merged.len());
    for item in merged {
        keys.push(item.row.get::<_, i64>("key"));
        edges.push(transaction_edge_from_row(&item.row, request_db)?);
    }
    if include_tags && !keys.is_empty() {
        load_edge_tags(&store.client, &keys, &mut edges, request_db).await?;
    }
    Ok(Some(TransactionConnection {
        page_info: PageInfo { has_next_page },
        edges,
    }))
}

fn amount(winston: String) -> Amount {
    let padded = format!("{winston:0>13}");
    let (whole, fractional) = padded.split_at(padded.len() - 12);
    let fractional = fractional.trim_end_matches('0');
    let ar = if fractional.is_empty() {
        whole.to_owned()
    } else {
        format!("{whole}.{fractional}")
    };
    Amount { winston, ar }
}

fn block_from_row(row: &Row, height_column: &str) -> GqlResult<Block> {
    let height = i32::try_from(row.get::<_, i64>(height_column))
        .map_err(|_| async_graphql::Error::new("Block height exceeds GraphQL Int"))?;
    let timestamp = i32::try_from(row.get::<_, i64>("timestamp"))
        .map_err(|_| async_graphql::Error::new("Block timestamp exceeds GraphQL Int"))?;
    Ok(Block {
        id: ID(URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>("hash"))),
        height,
        timestamp,
        previous: ID(row
            .get::<_, Option<Vec<u8>>>("previous_hash")
            .map(|v| URL_SAFE_NO_PAD.encode(v))
            .unwrap_or_default()),
    })
}

async fn blocks(
    ctx: &Context<'_>,
    ids: Vec<ID>,
    heights: BlockFilter,
    first: usize,
    after: Option<String>,
    sort: SortOrder,
) -> GqlResult<BlockConnection> {
    let mut sql = Sql::new(
        "SELECT b.hash,b.timestamp,b.height,b.previous_hash FROM public.canonical_blocks c JOIN public.blocks b ON b.height=c.height AND b.hash=c.block_hash WHERE b.timestamp IS NOT NULL",
    );
    if !ids.is_empty() {
        let ids = sql.bind(decode_list(&ids)?);
        sql.filter(format!("c.block_hash=ANY({ids}::bytea[])"));
    }
    sql.heights("c.height", heights);
    if let Some(after) = after.filter(|v| !v.is_empty()) {
        let cursor = decode_cursor(&after)?;
        let fields = cursor
            .as_array()
            .filter(|v| v.len() == 1)
            .ok_or_else(|| async_graphql::Error::new("Invalid block cursor"))?;
        let height = fields[0]
            .as_i64()
            .filter(|v| *v >= 0)
            .ok_or_else(|| async_graphql::Error::new("Invalid block cursor"))?;
        let height = sql.bind(height);
        sql.filter(format!("c.height {} {height}", sort.comparison()));
    }
    let limit = sql.bind((first + 1) as i64);
    sql.text
        .push_str(&format!(" ORDER BY c.height {} LIMIT {limit}", sort.sql()));
    let db = ctx.data::<Arc<RequestDb>>()?;
    let store = db.store().await?;
    let rows = store
        .client
        .query(&sql.text, &sql.params())
        .await
        .map_err(database_error)?;
    let has_next_page = rows.len() > first;
    db.consume(rows.len() * 256)?;
    let edges = rows
        .into_iter()
        .take(first)
        .map(|row| {
            let node = block_from_row(&row, "height")?;
            Ok(BlockEdge {
                cursor: encode_cursor(serde_json::json!([node.height])),
                node,
            })
        })
        .collect::<GqlResult<Vec<_>>>()?;
    Ok(BlockConnection {
        page_info: PageInfo { has_next_page },
        edges,
    })
}

#[cfg(test)]
mod tests;
