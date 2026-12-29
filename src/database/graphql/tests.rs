use super::*;
use anyhow::{Result, ensure};
use serde_json::{Value, json};

use crate::tag_index::{
    TagIndexBuildConfig, TagIndexHandle, TagIndexManifest, TagIndexPaths,
    build_or_catch_up_tag_index,
};

#[tokio::test]
async fn graphql_http_responses_disable_caching_on_success_and_errors() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/graphql", listener.local_addr().unwrap());
    let app = router::<()>(None).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for (request, status) in [
        (
            client.get(format!("{url}?query=%7B__typename%7D")),
            StatusCode::OK,
        ),
        (
            client.post(&url).json(&json!({"query": "{ __typename }"})),
            StatusCode::OK,
        ),
        (client.get(&url), StatusCode::BAD_REQUEST),
        (
            client.get(format!("{url}?query=%7B__typename%7D&variables=%5B%5D")),
            StatusCode::BAD_REQUEST,
        ),
        (
            client
                .post(&url)
                .json(&json!({"query": "{ unknownField }"})),
            StatusCode::BAD_REQUEST,
        ),
        (
            client
                .post(&url)
                .header("content-type", "application/json")
                .body("{"),
            StatusCode::BAD_REQUEST,
        ),
        (
            client
                .post(&url)
                .json(&json!({"query": " ".repeat(MAX_BODY_BYTES)})),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            client.request(reqwest::Method::PUT, &url),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    }
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn graphql_http_accepts_batches_within_limits() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/graphql", listener.local_addr().unwrap());
    let app = router::<()>(None).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client
        .post(&url)
        .json(&json!([
            {"query": "{ first: __typename }"},
            {"query": "{ second: __typename }"}
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body: Value = response.json().await.unwrap();
    let responses = body.as_array().unwrap();
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["data"]["first"], "Query");
    assert_eq!(responses[1]["data"]["second"], "Query");

    let response = client
        .post(&url)
        .json(&json!([
            {"query": "{ unknownField }"},
            {"query": "{ __typename }"}
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    let responses = body.as_array().unwrap();
    assert_eq!(responses.len(), 2);
    assert!(!responses[0]["errors"].as_array().unwrap().is_empty());
    assert_eq!(responses[1]["data"]["__typename"], "Query");

    let response = client.post(&url).json(&json!([])).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");

    let oversized = vec![json!({"query": "{ __typename }"}); MAX_BATCH_SIZE + 1];
    let response = client.post(&url).json(&oversized).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn graphql_http_accepts_bodies_up_to_100_kib() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/graphql", listener.local_addr().unwrap());
    let app = router::<()>(None).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client
        .post(&url)
        .json(&json!({"query": format!("{{ __typename }}{}", " ".repeat(70 * 1024))}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = client
        .post(&url)
        .json(&json!({"query": format!("{{ __typename }}{}", " ".repeat(100 * 1024))}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    server.abort();
    let _ = server.await;
}

async fn query(
    schema: &Schema,
    db: &Arc<RequestDb>,
    text: &str,
    variables: Value,
) -> Result<Value> {
    let response = schema
        .execute(
            async_graphql::Request::new(text)
                .variables(async_graphql::Variables::from_json(variables))
                .data(db.clone()),
        )
        .await;
    ensure!(
        response.errors.is_empty(),
        "GraphQL errors: {:?}",
        response.errors
    );
    Ok(response.data.into_json()?)
}

fn ids(page: &Value) -> Vec<String> {
    page["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"]["id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn amounts_preserve_precision_beyond_float_and_integer_ranges() {
    assert_eq!(amount("1".into()).ar, "0.000000000001");
    assert_eq!(amount("1000000000000".into()).ar, "1");
    assert_eq!(
        amount("340282366920938463463374607431768211455".into()).ar,
        "340282366920938463463374607.431768211455"
    );
}

#[test]
fn page_size_clamps_non_positive_and_large_values() {
    assert_eq!(page_size(None), 10);
    assert_eq!(page_size(Some(i32::MIN)), 1);
    assert_eq!(page_size(Some(-1)), 1);
    assert_eq!(page_size(Some(0)), 1);
    assert_eq!(page_size(Some(1)), 1);
    assert_eq!(page_size(Some(MAX_PAGE as i32)), MAX_PAGE);
    assert_eq!(page_size(Some(i32::MAX)), MAX_PAGE);
}

#[test]
fn owner_key_falls_back_when_public_key_is_missing() {
    let missing = Owner {
        address: "address".into(),
        key: None,
    };
    assert_eq!(missing.key_value(), "<not-found>");
    let indexed = Owner {
        address: "address".into(),
        key: Some("key".into()),
    };
    assert_eq!(indexed.key_value(), "key");
}

#[tokio::test]
async fn graphql_validation_rejects_unsupported_operations_and_abuse() {
    let schema = schema();
    for (text, expected) in [
        (
            "{ transactions { edges { node { unknownField } } } }",
            "unknownfield",
        ),
        ("mutation { deleteEverything }", "mutation"),
        (
            "subscription { transactions { edges { cursor } } }",
            "subscription",
        ),
        (
            "{ transactions(after: \"bad!\") { edges { cursor } } }",
            "invalid cursor",
        ),
        (
            "{ blocks(after: \"W10\") { edges { cursor } } }",
            "invalid block cursor",
        ),
        (
            "{ transactions(tags: [{name: \"a\", values: [\"b\"], op: NEQ}]) { edges { cursor } } }",
            "neq",
        ),
    ] {
        let response = schema.execute(text).await;
        assert!(
            response
                .errors
                .iter()
                .any(|error| error.message.to_ascii_lowercase().contains(expected)),
            "unexpected errors for {text}: {:?}",
            response.errors
        );
    }
    let response = schema
        .execute("{ __type(name: \"Transaction\") { name } }")
        .await;
    assert!(response.errors.is_empty());
    assert_eq!(
        response.data.into_json().unwrap()["__type"]["name"],
        "Transaction"
    );
}

#[tokio::test]
async fn paused_tag_filters_reject_variables_and_aliases_before_database_access() {
    let db = Arc::new(RequestDb {
        source: None,
        tag_search_enabled: false,
        filter_indexes_enabled: false,
        tag_index: None,
        connection: Mutex::new(None),
        remaining_bytes: AtomicUsize::new(MAX_RESULT_BYTES),
    });
    let response = schema()
        .execute(
            async_graphql::Request::new(
                "query($tags:[TagFilter!]!){selected:transactions(tags:$tags){edges{node{id}}}}",
            )
            .variables(async_graphql::Variables::from_json(
                json!({"tags":[{"name":"App-Name","values":["test"]}]}),
            ))
            .data(db),
        )
        .await;
    assert_eq!(response.errors.len(), 1);
    assert_eq!(
        response.errors[0].message,
        "Tag filtering is temporarily unavailable"
    );
}

#[tokio::test]
#[ignore = "requires ar_io_rust_test; isolated fixture transaction is rolled back"]
async fn graphql_filters_cursors_and_metadata_match_gateway_contract() -> Result<()> {
    let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
    ensure!(
        store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get::<_, String>(0)
            == "ar_io_rust_test",
        "requires dedicated test database"
    );
    store.client.batch_execute("BEGIN").await?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos()
        .to_le_bytes();
    let owner = crate::sha256(&[&nonce, b"owner"]).to_vec();
    let public_key = [owner.clone(), owner.clone()].concat();
    let recipient = crate::sha256(&[&nonce, b"recipient"]).to_vec();
    store
        .client
        .execute(
            "INSERT INTO public.owners(address,public_key) VALUES($1,$2)",
            &[&owner, &public_key],
        )
        .await?;
    let height: i64 = store
        .client
        .query_one(
            "SELECT coalesce(max(height),0)+1000 FROM public.canonical_blocks",
            &[],
        )
        .await?
        .get(0);
    let mut block_ids = Vec::new();
    for i in 0..2u8 {
        let digest = crate::sha256(&[&nonce, &[i], b"block"]);
        let hash = [digest.as_slice(), &digest[..16]].concat();
        store.client.execute("INSERT INTO public.blocks(height,hash,previous_hash,tx_root,weave_size,timestamp) VALUES($1,$2,$2,''::bytea,0,1000000)", &[&(height+i64::from(i)),&hash]).await?;
        store.client.execute("INSERT INTO public.canonical_blocks(height,block_hash,metadata_complete) VALUES($1,$2,true)", &[&(height+i64::from(i)),&hash]).await?;
        block_ids.push(URL_SAFE_NO_PAD.encode(hash));
    }
    let mut keys = Vec::new();
    let mut object_ids = Vec::new();
    for i in 0..6u8 {
        let id = crate::sha256(&[&nonce, &[i], b"object"]).to_vec();
        let kind = if i == 2 || i == 3 { 1_i16 } else { 0_i16 };
        let key: i64 = store.client.query_one(
            "INSERT INTO public.objects(id,kind,metadata_complete,signature,anchor,owner_address,target,data_size,content_type,signature_type,quantity,reward,indexed_at)
             VALUES($1,$2,true,$1,''::bytea,$3,$4,123,'text/plain',1,1234567890123,1,1000000) RETURNING key", &[&id,&kind,&owner,&recipient]
        ).await?.get(0);
        keys.push(key);
        object_ids.push(URL_SAFE_NO_PAD.encode(&id));
        if i == 5 {
            continue;
        }
        let location: Option<i64> = if kind == 1 {
            let offset = 1000 * i64::from(i);
            Some(store.client.query_one(
                "INSERT INTO public.item_locations(object_key,parent_key,root_key,path,item_offset,item_size,data_offset) VALUES($1,$2,$2,ARRAY[$3::bigint]::numeric[],$3::bigint,500,100) RETURNING key",
                &[&key,&keys[0],&offset]
            ).await?.get(0))
        } else {
            None
        };
        let position = if i == 1 { 1_i32 } else { 0_i32 };
        let placed_height = height + i64::from(i == 4);
        store.client.execute("INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id,location_key) VALUES($1,$2,$3,$4,$5,$6)", &[&key,&placed_height,&position,&kind,&id,&location]).await?;
    }
    let app_name = format!("GraphQL-{}", u128::from_le_bytes(nonce));
    let shape_name = format!("Shape-{}", u128::from_le_bytes(nonce));
    for (i, key) in keys.iter().enumerate() {
        let color = if i == 2 || i == 4 { "blue" } else { "red" };
        let shape = if i == 3 { "circle" } else { "square" };
        for (name, value) in [
            (app_name.as_str(), color),
            (shape_name.as_str(), shape),
            (app_name.as_str(), color),
        ]
        .into_iter()
        {
            let mut dictionary = Vec::new();
            for (table, bytes) in [
                ("tag_names", name.as_bytes()),
                ("tag_values", value.as_bytes()),
            ] {
                let lookup = if table == "tag_values" {
                    "SELECT key FROM public.tag_values
                     WHERE public.object_id_prefix(sha256(value))=public.object_id_prefix(sha256($1::bytea))
                       AND value=$1"
                } else {
                    "SELECT key FROM public.tag_names WHERE sha256(value)=sha256($1::bytea) AND value=$1"
                };
                let rows = store.client.query(lookup, &[&bytes]).await?;
                let key: i64 = if let Some(row) = rows.first() {
                    row.get(0)
                } else {
                    store
                        .client
                        .query_one(
                            &format!("INSERT INTO public.{table}(value) VALUES($1) RETURNING key"),
                            &[&bytes],
                        )
                        .await?
                        .get(0)
                };
                dictionary.push(key);
            }
            store.client.execute(
                "INSERT INTO public.object_tags(object_key,refs) VALUES($1,int8send($2::bigint)||int8send($3::bigint))
                 ON CONFLICT(object_key) DO UPDATE SET refs=object_tags.refs||EXCLUDED.refs",
                &[key,&dictionary[0],&dictionary[1]],
            ).await?;
        }
    }
    let mut db = Arc::new(RequestDb {
        source: None,
        tag_search_enabled: true,
        filter_indexes_enabled: true,
        tag_index: None,
        connection: Mutex::new(Some(store)),
        remaining_bytes: AtomicUsize::new(MAX_RESULT_BYTES),
    });
    let schema = schema();
    let full = query(
        &schema,
        &db,
        r#"
        query Detail($id:ID!,$show:Boolean!) {
          selected:transaction(id:$id) { ...Details tags @include(if:$show) { name value } }
        }
        fragment Details on Transaction {
          id anchor signature signatureType recipient owner { address key }
          fee { winston ar } quantity { winston ar } data { size type }
          block { id height timestamp previous } parent { id } bundledIn { id }
        }"#,
        json!({"id":object_ids[0],"show":true}),
    )
    .await?;
    let tx = &full["selected"];
    ensure!(
        tx["id"] == object_ids[0] && tx["signature"] == object_ids[0],
        "transaction identity changed"
    );
    ensure!(
        tx["owner"]["address"] == URL_SAFE_NO_PAD.encode(&owner)
            && tx["owner"]["key"] == URL_SAFE_NO_PAD.encode(&public_key),
        "owner fields differ"
    );
    ensure!(
        tx["quantity"]["ar"] == "1.234567890123" && tx["fee"]["ar"] == "0.000000000001",
        "amount precision lost"
    );
    ensure!(
        tx["data"] == json!({"size":"123","type":"text/plain"})
            && tx["block"]["id"] == block_ids[0],
        "metadata differs"
    );
    ensure!(
        tx["tags"]
            == json!([{"name":app_name,"value":"red"},{"name":shape_name,"value":"square"},{"name":app_name,"value":"red"}]),
        "ordered duplicate tags lost"
    );
    ensure!(
        tx["parent"].is_null() && tx["bundledIn"].is_null(),
        "L1 gained a parent"
    );
    let items = query(
        &schema,
        &db,
        "query($id:ID!){transaction(id:$id){parent{id} bundledIn{id}}}",
        json!({"id":object_ids[2]}),
    )
    .await?;
    ensure!(
        items["transaction"]["parent"]["id"] == object_ids[0]
            && items["transaction"]["bundledIn"]["id"] == object_ids[0],
        "bundle parent lost"
    );
    let orphan = query(
        &schema,
        &db,
        "query($id:ID!){transaction(id:$id){id}}",
        json!({"id":object_ids[5]}),
    )
    .await?;
    ensure!(
        orphan["transaction"].is_null(),
        "unplaced metadata leaked into canonical results"
    );

    let page_query = "query($ids:[ID!],$after:String,$sort:SortOrder){transactions(ids:$ids,first:2,after:$after,sort:$sort){pageInfo{hasNextPage} edges{cursor node{id}}}}";
    let mut item_order = vec![2, 3];
    item_order.sort_by_key(|i| URL_SAFE_NO_PAD.decode(&object_ids[*i]).unwrap());
    let ascending: Vec<String> = [vec![0], item_order, vec![1, 4]]
        .concat()
        .iter()
        .map(|i| object_ids[*i].clone())
        .collect();
    for sort in ["HEIGHT_ASC", "HEIGHT_DESC"] {
        let mut collected = Vec::new();
        let mut cursor = Value::Null;
        loop {
            let page = query(
                &schema,
                &db,
                page_query,
                json!({"ids":object_ids,"sort":sort,"after":cursor}),
            )
            .await?;
            let page = &page["transactions"];
            collected.extend(ids(page));
            if page["pageInfo"]["hasNextPage"] == false {
                break;
            }
            cursor = page["edges"].as_array().unwrap().last().unwrap()["cursor"].clone();
            ensure!(collected.len() <= 5, "pagination did not advance");
        }
        let expected = if sort == "HEIGHT_ASC" {
            ascending.clone()
        } else {
            ascending.iter().rev().cloned().collect()
        };
        ensure!(
            collected == expected,
            "cursor ordering differs: {collected:?} != {expected:?}"
        );
    }
    let combined = query(&schema,&db,
        "query($ids:[ID!],$owners:[String!],$recipients:[String!],$tags:[TagFilter!],$block:BlockFilter){transactions(ids:$ids,owners:$owners,recipients:$recipients,tags:$tags,block:$block,sort:HEIGHT_ASC){edges{node{id}}}}",
        json!({"ids":object_ids,"owners":[URL_SAFE_NO_PAD.encode(&public_key)],"recipients":[URL_SAFE_NO_PAD.encode(&recipient)],"tags":[{"name":app_name,"values":["red","blue"]},{"name":shape_name,"values":["square"]}],"block":{"min":height,"max":height}})).await?;
    let expected: Vec<_> = ascending
        .iter()
        .filter(|id| **id != object_ids[3] && **id != object_ids[4])
        .cloned()
        .collect();
    ensure!(
        ids(&combined["transactions"]) == expected,
        "combined filters or tag deduplication differ"
    );
    for (extra, expected) in [
        (
            "bundledIn:null".to_owned(),
            vec![
                object_ids[0].clone(),
                object_ids[1].clone(),
                object_ids[4].clone(),
            ],
        ),
        (
            format!("parent:[\"{}\"]", object_ids[0]),
            ascending
                .iter()
                .filter(|id| **id == object_ids[2] || **id == object_ids[3])
                .cloned()
                .collect(),
        ),
        (
            format!("bundledIn:null,parent:[\"{}\"]", object_ids[0]),
            vec![
                object_ids[0].clone(),
                object_ids[1].clone(),
                object_ids[4].clone(),
            ],
        ),
        ("bundledIn:[]".to_owned(), vec![]),
        (format!("tags:[{{name:\"{app_name}\",values:[]}}]"), vec![]),
        (
            format!(
                "tags:[{{name:\"{}\",values:[\"red\"]}}]",
                app_name.to_lowercase()
            ),
            vec![],
        ),
    ] {
        let text = format!(
            "query($ids:[ID!]){{transactions(ids:$ids,sort:HEIGHT_ASC,{extra}){{edges{{node{{id}}}}}}}}"
        );
        let result = query(&schema, &db, &text, json!({"ids":object_ids})).await?;
        ensure!(
            ids(&result["transactions"]) == expected,
            "filter semantics differ for {extra}"
        );
    }
    let tag_page_query = "query($tags:[TagFilter!],$after:String,$sort:SortOrder){transactions(tags:$tags,first:2,after:$after,sort:$sort){pageInfo{hasNextPage} edges{cursor node{id}}}}";
    let mut tag_groups = vec![
        json!({"name":app_name,"values":["red","blue"]}),
        json!({"name":shape_name,"values":["square"]}),
        json!({"name":app_name,"values":["red","blue"]}),
    ];
    for reverse_filters in [false, true] {
        if reverse_filters {
            tag_groups.swap(0, 1);
        }
        for sort in ["HEIGHT_ASC", "HEIGHT_DESC"] {
            let mut collected = Vec::new();
            let mut cursor = Value::Null;
            loop {
                let page = query(
                    &schema,
                    &db,
                    tag_page_query,
                    json!({"tags":tag_groups,"after":cursor,"sort":sort}),
                )
                .await?;
                let page = &page["transactions"];
                collected.extend(ids(page));
                ensure!(collected.len() <= 4, "tag pagination repeated an item");
                if page["pageInfo"]["hasNextPage"] == false {
                    break;
                }
                cursor = page["edges"].as_array().unwrap().last().unwrap()["cursor"].clone();
            }
            let mut expected: Vec<_> = ascending
                .iter()
                .filter(|id| **id != object_ids[3])
                .cloned()
                .collect();
            if sort == "HEIGHT_DESC" {
                expected.reverse();
            }
            ensure!(collected == expected, "tag intersection pagination differs");
        }
    }
    for (tags, expected) in [
        (
            json!([{"name":app_name,"values":["red","blue"]},{"name":app_name,"values":["blue"]}]),
            vec![object_ids[2].clone(), object_ids[4].clone()],
        ),
        (
            json!([{"name":app_name,"values":["red","blue","red"]},{"name":app_name,"values":["blue","red"]}]),
            ascending[..2].to_vec(),
        ),
        (
            json!([{"name":app_name,"values":["blue","missing"]},{"name":shape_name,"values":["square"]}]),
            vec![object_ids[2].clone(), object_ids[4].clone()],
        ),
        (
            json!([{"name":app_name,"values":[]},{"name":shape_name,"values":["square"]}]),
            vec![],
        ),
        (
            json!([{"name":app_name.to_lowercase(),"values":["red"]},{"name":shape_name,"values":["square"]}]),
            vec![],
        ),
        (json!([{"name":app_name,"values":[]}]), vec![]),
    ] {
        let result = query(
            &schema,
            &db,
            tag_page_query,
            json!({"tags":tags,"sort":"HEIGHT_ASC"}),
        )
        .await?;
        ensure!(
            ids(&result["transactions"]) == expected,
            "tag group semantics differ"
        );
    }
    let block_page=query(&schema,&db,"query($ids:[ID!]){blocks(ids:$ids,first:1,sort:HEIGHT_ASC){pageInfo{hasNextPage} edges{cursor node{id height previous timestamp}}}}",json!({"ids":block_ids})).await?;
    ensure!(
        block_page["blocks"]["pageInfo"]["hasNextPage"] == true
            && block_page["blocks"]["edges"][0]["node"]["id"] == block_ids[0],
        "block pagination differs"
    );
    let block_next=query(&schema,&db,"query($ids:[ID!],$after:String,$id:String!){block(id:$id){id} blocks(ids:$ids,after:$after,sort:HEIGHT_ASC){pageInfo{hasNextPage} edges{node{id}}}}",json!({"ids":block_ids,"id":block_ids[0],"after":block_page["blocks"]["edges"][0]["cursor"]})).await?;
    ensure!(
        block_next["block"]["id"] == block_ids[0]
            && ids(&block_next["blocks"]) == vec![block_ids[1].clone()]
            && block_next["blocks"]["pageInfo"]["hasNextPage"] == false,
        "block lookup or final page differs"
    );
    {
        let store = db.store().await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
        store
            .client
            .execute(
                "UPDATE public.objects SET metadata_complete=false WHERE key=$1",
                &[&keys[0]],
            )
            .await?;
        let row = store.client.query_one(
            "SELECT owner_filter,recipient_filter FROM public.canonical_placements WHERE object_key=$1",
            &[&keys[0]],
        ).await?;
        ensure!(
            row.get::<_, Option<i64>>(0).is_none() && row.get::<_, Option<i64>>(1).is_none(),
            "incomplete metadata retained searchable fingerprints"
        );
    }
    let owner_page =
        "query($owners:[String!]){transactions(owners:$owners,sort:HEIGHT_ASC){edges{node{id}}}}";
    let incomplete = query(
        &schema,
        &db,
        owner_page,
        json!({"owners":[URL_SAFE_NO_PAD.encode(&owner)]}),
    )
    .await?;
    ensure!(
        ids(&incomplete["transactions"])
            == ascending
                .iter()
                .filter(|id| **id != object_ids[0])
                .cloned()
                .collect::<Vec<_>>(),
        "incomplete metadata remained visible"
    );
    {
        let store = db.store().await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
        store
            .client
            .execute(
                "UPDATE public.objects SET metadata_complete=true WHERE key=$1",
                &[&keys[0]],
            )
            .await?;
        store
            .client
            .execute(
                "UPDATE public.objects SET target=''::bytea WHERE key=$1",
                &[&keys[2]],
            )
            .await?;
        let empty: bool = store.client.query_one(
            "SELECT recipient_filter IS NULL FROM public.canonical_placements WHERE object_key=$1", &[&keys[2]],
        ).await?.get(0);
        ensure!(empty, "empty recipient consumed a fingerprint index entry");
    }
    let resumed = query(
        &schema,
        &db,
        owner_page,
        json!({"owners":[URL_SAFE_NO_PAD.encode(&public_key)]}),
    )
    .await?;
    ensure!(
        ids(&resumed["transactions"]) == ascending,
        "metadata completion or owner alias lost placement"
    );
    let mixed_query = "query($recipients:[String!],$tags:[TagFilter!],$after:String,$sort:SortOrder){
        transactions(recipients:$recipients,tags:$tags,after:$after,sort:$sort,first:1){
            pageInfo{hasNextPage} edges{cursor node{id signature owner{address key} tags{name value}}}}}";
    for indexes_enabled in [true, false] {
        Arc::get_mut(&mut db).unwrap().filter_indexes_enabled = indexes_enabled;
        if !indexes_enabled {
            db.store()
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?
                .client
                .execute(
                    "UPDATE public.canonical_placements SET owner_filter=NULL,recipient_filter=NULL
                 WHERE object_key=ANY($1)",
                    &[&keys],
                )
                .await?;
            for alias in [&owner, &public_key] {
                let page=query(&schema,&db,
                    "query($owners:[String!]){transactions(owners:$owners,first:25,sort:HEIGHT_ASC){edges{node{id}}}}",
                    json!({"owners":[URL_SAFE_NO_PAD.encode(alias)]})
                ).await?;
                ensure!(
                    ids(&page["transactions"]) == ascending,
                    "disabled helper mode lost owner matches with stale fingerprints"
                );
            }
        }
        for sort in ["HEIGHT_ASC", "HEIGHT_DESC"] {
            let mut collected = Vec::new();
            let mut cursor = Value::Null;
            loop {
                let page = query(&schema,&db,mixed_query,json!({
                "recipients":["",URL_SAFE_NO_PAD.encode(&recipient),"",URL_SAFE_NO_PAD.encode(&recipient)],
                "tags":[{"name":app_name,"values":["red","blue"]}],"after":cursor,"sort":sort
            })).await?;
                let page = &page["transactions"];
                for edge in page["edges"].as_array().unwrap() {
                    ensure!(
                        edge["node"]["signature"] == edge["node"]["id"]
                            && edge["node"]["owner"]["key"] == URL_SAFE_NO_PAD.encode(&public_key),
                        "filtered page lost full metadata"
                    );
                }
                collected.extend(ids(page));
                ensure!(
                    collected.len() <= ascending.len(),
                    "mixed filter repeated a page"
                );
                if page["pageInfo"]["hasNextPage"] == false {
                    break;
                }
                let next = page["edges"][0]["cursor"].clone();
                ensure!(next != cursor, "mixed cursor did not advance");
                cursor = next;
            }
            let expected: Vec<_> = if sort == "HEIGHT_ASC" {
                ascending.clone()
            } else {
                ascending.iter().rev().cloned().collect()
            };
            ensure!(
                collected == expected,
                "mixed-recipient ordering, deduplication, or lookahead differs"
            );
        }
    }
    Arc::get_mut(&mut db).unwrap().filter_indexes_enabled = true;
    db.store().await.map_err(|e|anyhow::anyhow!("{e:?}"))?.client.execute(
        "UPDATE public.canonical_placements p SET owner_filter=public.graphql_filter(o.owner_address),
         recipient_filter=CASE WHEN o.target<>''::bytea THEN public.graphql_filter(o.target) END
         FROM public.objects o WHERE o.key=p.object_key AND p.object_key=ANY($1)", &[&keys]
    ).await?;
    {
        let store = db.store().await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let other = crate::sha256(&[&nonce, b"other-owner"]).to_vec();
        store
            .client
            .execute(
                "INSERT INTO public.owners(address,public_key) VALUES($1,$1)",
                &[&other],
            )
            .await?;
        store
            .client
            .execute(
                "UPDATE public.objects SET owner_address=$2,target=$2 WHERE key=$1",
                &[&keys[4], &other],
            )
            .await?;
        store
            .client
            .execute(
                "UPDATE public.canonical_placements SET owner_filter=public.graphql_filter($2),
             recipient_filter=public.graphql_filter($3) WHERE object_key=$1",
                &[&keys[4], &owner, &recipient],
            )
            .await?;
    }
    for (field, value) in [
        ("owners", URL_SAFE_NO_PAD.encode(&owner)),
        ("recipients", URL_SAFE_NO_PAD.encode(&recipient)),
    ] {
        let text = format!(
            "query($values:[String!],$tags:[TagFilter!]){{transactions({field}:$values,tags:$tags,first:1,sort:HEIGHT_DESC){{pageInfo{{hasNextPage}} edges{{node{{id}}}}}}}}"
        );
        let page = query(
            &schema,
            &db,
            &text,
            json!({"values":[value],"tags":[{"name":app_name,"values":["red","blue"]}]}),
        )
        .await?;
        ensure!(
            ids(&page["transactions"]) == vec![object_ids[1].clone()]
                && page["transactions"]["pageInfo"]["hasNextPage"] == true,
            "fingerprint collision was accepted or filtered after the page limit"
        );
    }
    {
        let store = db.store().await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
        store
            .client
            .execute(
                "UPDATE public.objects SET owner_address=$2,target=$3 WHERE key=$1",
                &[&keys[4], &owner, &recipient],
            )
            .await?;
        store
            .client
            .execute(
                "UPDATE public.blocks SET timestamp=NULL WHERE height=$1",
                &[&(height + 1)],
            )
            .await?;
    }
    let ready = query(
        &schema,
        &db,
        owner_page,
        json!({"owners":[URL_SAFE_NO_PAD.encode(&owner)]}),
    )
    .await?;
    ensure!(
        ids(&ready["transactions"])
            == ascending
                .iter()
                .filter(|id| **id != object_ids[4])
                .cloned()
                .collect::<Vec<_>>(),
        "block without a timestamp entered the page"
    );
    db.store()
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .client
        .execute(
            "UPDATE public.blocks SET timestamp=1000001 WHERE height=$1",
            &[&(height + 1)],
        )
        .await?;
    Arc::get_mut(&mut db).unwrap().tag_search_enabled = false;
    let paused = query(
        &schema,
        &db,
        "query($id:ID!){transaction(id:$id){id tags{name value}} transactions(ids:[$id],tags:[]){edges{node{id}}}}",
        json!({"id":object_ids[0]}),
    )
    .await?;
    ensure!(
        paused["transaction"]["id"] == object_ids[0]
            && paused["transaction"]["tags"] == tx["tags"]
            && ids(&paused["transactions"]) == vec![object_ids[0].clone()],
        "pausing tag filters changed ID lookup or returned tags"
    );
    let store = db
        .store()
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    store
        .client
        .execute(
            "DELETE FROM public.canonical_blocks WHERE height=$1",
            &[&height],
        )
        .await?;
    drop(store);
    let removed = query(
        &schema,
        &db,
        "query($ids:[ID!]){transactions(ids:$ids){edges{node{id}}}}",
        json!({"ids":object_ids}),
    )
    .await?;
    ensure!(
        ids(&removed["transactions"]) == vec![object_ids[4].clone()],
        "fork removal left stale transactions or items"
    );
    let removed_owner = query(
        &schema,
        &db,
        owner_page,
        json!({"owners":[URL_SAFE_NO_PAD.encode(&owner)]}),
    )
    .await?;
    ensure!(
        ids(&removed_owner["transactions"]) == vec![object_ids[4].clone()],
        "owner index retained a reorged placement"
    );
    db.store()
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?
        .client
        .batch_execute("ROLLBACK")
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a canonical transaction in ar_io_rust_test; run serially"]
async fn graphql_id_only_queries_do_not_wait_for_unrequested_tags() -> Result<()> {
    let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
    ensure!(
        store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get::<_, String>(0)
            == "ar_io_rust_test",
        "requires dedicated test database"
    );
    let row = store
        .client
        .query_one(
            "SELECT o.id FROM public.objects o
         JOIN public.canonical_placements p ON p.object_key=o.key
         JOIN public.canonical_blocks c ON c.height=p.block_height
         JOIN public.blocks b ON b.height=c.height AND b.hash=c.block_hash
         WHERE o.metadata_complete AND b.timestamp IS NOT NULL
           AND EXISTS(SELECT 1 FROM public.object_tags t WHERE t.object_key=o.key) LIMIT 1",
            &[],
        )
        .await?;
    let id = URL_SAFE_NO_PAD.encode(row.get::<_, Vec<u8>>(0));
    let blocker = store.reconnect().await?;
    let db = Arc::new(RequestDb {
        source: Some(Arc::new(store)),
        tag_search_enabled: true,
        filter_indexes_enabled: false,
        tag_index: None,
        connection: Mutex::new(None),
        remaining_bytes: AtomicUsize::new(MAX_RESULT_BYTES),
    });
    let schema = schema();
    blocker
        .client
        .batch_execute("BEGIN; LOCK TABLE public.object_tags IN ACCESS EXCLUSIVE MODE")
        .await?;
    let response = schema
        .execute(
            async_graphql::Request::new(
                "query($id:ID!){single:transaction(id:$id){id}
             many:transactions(ids:[$id]){edges{node{id hidden:tags @skip(if:true){name}}}}}",
            )
            .variables(async_graphql::Variables::from_json(json!({"id":id})))
            .data(db.clone()),
        )
        .await;
    blocker.client.batch_execute("ROLLBACK").await?;
    ensure!(
        response.errors.is_empty(),
        "unrequested tags blocked ID retrieval: {:?}",
        response.errors
    );
    let value = response.data.into_json()?;
    ensure!(
        value["single"]["id"] == id && value["many"]["edges"][0]["node"]["id"] == id,
        "ID-only result differs"
    );
    let tagged = query(
        &schema,
        &db,
        "query($id:ID!){transaction(id:$id){id} transaction(id:$id){...Fields}
         transactions(ids:[$id]){edges{node{...Fields}}}}
         fragment Fields on Transaction { selected:tags{name value} }",
        json!({"id":id}),
    )
    .await?;
    let store = db
        .store()
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    let rows = store
        .client
        .query(
            "SELECT n.value,v.value FROM public.objects o
         JOIN LATERAL public.read_object_tags(o.key) t ON true
         JOIN public.tag_names n ON n.key=t.name_key JOIN public.tag_values v ON v.key=t.value_key
         WHERE o.id=$1 ORDER BY t.ordinal",
            &[&URL_SAFE_NO_PAD.decode(&id)?],
        )
        .await?;
    let expected: Vec<_> = rows
        .iter()
        .map(|row| {
            json!({
                "name":String::from_utf8_lossy(&row.get::<_,Vec<u8>>(0)),
                "value":String::from_utf8_lossy(&row.get::<_,Vec<u8>>(1)),
            })
        })
        .collect();
    ensure!(
        tagged["transaction"]["selected"] == json!(expected)
            && tagged["transactions"]["edges"][0]["node"]["selected"] == json!(expected),
        "aliased or fragmented tag selection differs"
    );
    Ok(())
}

async fn insert_object_tags(store: &BlockStore, key: i64, tags: &[(&str, &str)]) -> Result<()> {
    for (name, value) in tags {
        let mut dictionary = Vec::new();
        for (table, bytes) in [
            ("tag_names", name.as_bytes()),
            ("tag_values", value.as_bytes()),
        ] {
            let lookup = if table == "tag_values" {
                "SELECT key FROM public.tag_values
                 WHERE public.object_id_prefix(sha256(value))=public.object_id_prefix(sha256($1::bytea))
                   AND value=$1"
            } else {
                "SELECT key FROM public.tag_names WHERE sha256(value)=sha256($1::bytea) AND value=$1"
            };
            let rows = store.client.query(lookup, &[&bytes]).await?;
            let key: i64 = if let Some(row) = rows.first() {
                row.get(0)
            } else {
                store
                    .client
                    .query_one(
                        &format!("INSERT INTO public.{table}(value) VALUES($1) RETURNING key"),
                        &[&bytes],
                    )
                    .await?
                    .get(0)
            };
            dictionary.push(key);
        }
        store
            .client
            .execute(
                "INSERT INTO public.object_tags(object_key,refs) VALUES($1,int8send($2::bigint)||int8send($3::bigint))
                 ON CONFLICT(object_key) DO UPDATE SET refs=object_tags.refs||EXCLUDED.refs",
                &[&key, &dictionary[0], &dictionary[1]],
            )
            .await?;
    }
    Ok(())
}

const TAG_PAGE_QUERY: &str = r#"
query($tags:[TagFilter!],$after:String,$sort:SortOrder,$first:Int){
  transactions(tags:$tags,after:$after,sort:$sort,first:$first){
    pageInfo{hasNextPage}
    edges{cursor node{id anchor signature recipient owner{address key} fee{winston ar}
      quantity{winston ar} data{size type} block{id height timestamp previous}
      parent{id} bundledIn{id} tags{name value}}}
  }
}"#;

const TAG_COMBINED_QUERY: &str = r#"
query($tags:[TagFilter!],$owners:[String!],$recipients:[String!],$parent:[ID!],
      $block:BlockFilter,$sort:SortOrder,$first:Int,$after:String){
  withParent: transactions(tags:$tags,owners:$owners,recipients:$recipients,bundledIn:$parent,
    block:$block,sort:$sort,first:$first,after:$after){...Page}
  l1: transactions(tags:$tags,owners:$owners,recipients:$recipients,bundledIn:null,
    block:$block,sort:$sort,first:$first,after:$after){...Page}
  all: transactions(tags:$tags,owners:$owners,recipients:$recipients,
    block:$block,sort:$sort,first:$first,after:$after){...Page}
}
fragment Page on TransactionConnection {
  pageInfo{hasNextPage}
  edges{cursor node{id tags{name value} owner{address key} parent{id} bundledIn{id} block{height}}}
}"#;

async fn run_tag_index_parity_suite(
    schema: &Schema,
    db: &Arc<RequestDb>,
    app_name: &str,
    shape_name: &str,
    owner_key: &str,
    recipient: &str,
    other_recipient: &str,
    parent_id: &str,
    base: i64,
) -> Result<Vec<Value>> {
    let mut results = Vec::new();
    let single_tag_cases = [
        json!([{"name": shape_name, "values": ["square"]}]),
        json!([{"name": app_name, "values": ["red"]}]),
        json!([{"name": app_name, "values": ["red", "blue"]}]),
        json!([{"name": app_name, "values": ["red", "blue", "green"]}]),
        json!([
            {"name": app_name, "values": ["red", "blue"]},
            {"name": shape_name, "values": ["square"]}
        ]),
        json!([
            {"name": app_name, "values": ["red", "blue"]},
            {"name": app_name, "values": ["blue", "red"]}
        ]),
    ];
    for tags in &single_tag_cases {
        for sort in ["HEIGHT_ASC", "HEIGHT_DESC"] {
            results.push(
                query(
                    schema,
                    db,
                    TAG_PAGE_QUERY,
                    json!({"tags": tags, "sort": sort, "first": 25}),
                )
                .await?,
            );
        }
    }
    for sort in ["HEIGHT_ASC", "HEIGHT_DESC"] {
        for (tags, recipients, block) in [
            (
                json!([
                    {"name": app_name, "values": ["red", "blue"]},
                    {"name": shape_name, "values": ["square", "circle"]}
                ]),
                json!([recipient, other_recipient]),
                json!({"min": base, "max": base + 2}),
            ),
            (
                json!([{"name": shape_name, "values": ["square"]}]),
                json!([recipient]),
                json!({"min": base, "max": base}),
            ),
            (
                json!([{"name": shape_name, "values": ["square"]}]),
                json!([recipient, other_recipient]),
                json!({"min": base + 2, "max": base + 2}),
            ),
            (
                json!([{"name": shape_name, "values": ["square"]}]),
                json!([recipient]),
                json!({"min": base + 1, "max": base + 1}),
            ),
        ] {
            results.push(
                query(
                    schema,
                    db,
                    TAG_COMBINED_QUERY,
                    json!({
                        "tags": tags,
                        "owners": [owner_key],
                        "recipients": recipients,
                        "parent": [parent_id],
                        "block": block,
                        "sort": sort,
                        "first": 25
                    }),
                )
                .await?,
            );
        }
    }
    for sort in ["HEIGHT_ASC", "HEIGHT_DESC"] {
        let mut cursor = Value::Null;
        let mut pages = 0;
        loop {
            let page = query(
                schema,
                db,
                TAG_PAGE_QUERY,
                json!({
                    "tags": [{"name": shape_name, "values": ["square"]}],
                    "sort": sort,
                    "first": 1,
                    "after": cursor
                }),
            )
            .await?;
            pages += 1;
            ensure!(pages <= 10, "pagination did not terminate");
            let connection = &page["transactions"];
            let done = connection["pageInfo"]["hasNextPage"] == false;
            if !done {
                cursor = connection["edges"].as_array().unwrap().last().unwrap()["cursor"].clone();
            }
            results.push(page);
            if done {
                break;
            }
        }
    }
    Ok(results)
}

#[tokio::test]
#[ignore = "requires ar_io_rust_test; isolated fixture transaction is rolled back"]
async fn graphql_tag_index_matches_sql_across_tip_and_late_rows() -> Result<()> {
    let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
    ensure!(
        store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get::<_, String>(0)
            == "ar_io_rust_test",
        "requires dedicated test database"
    );
    store.client.batch_execute("BEGIN").await?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos()
        .to_le_bytes();
    let owner = crate::sha256(&[&nonce, b"index-owner"]).to_vec();
    let public_key = [owner.clone(), owner.clone()].concat();
    let other_owner = crate::sha256(&[&nonce, b"index-other-owner"]).to_vec();
    let recipient = crate::sha256(&[&nonce, b"index-recipient"]).to_vec();
    let other_recipient = crate::sha256(&[&nonce, b"index-other-recipient"]).to_vec();
    store
        .client
        .execute(
            "INSERT INTO public.owners(address,public_key) VALUES($1,$2)",
            &[&owner, &public_key],
        )
        .await?;
    store
        .client
        .execute(
            "INSERT INTO public.owners(address,public_key) VALUES($1,$1)",
            &[&other_owner],
        )
        .await?;
    let base: i64 = store
        .client
        .query_one(
            "SELECT coalesce(max(height),0)+1000 FROM public.canonical_blocks",
            &[],
        )
        .await?
        .get(0);
    let mut block_hashes = Vec::new();
    for i in 0..3i64 {
        let digest = crate::sha256(&[&nonce, &i.to_le_bytes(), b"index-block"]);
        let hash = [digest.as_slice(), &digest[..16]].concat();
        store
            .client
            .execute(
                "INSERT INTO public.blocks(height,hash,previous_hash,tx_root,weave_size,timestamp)
                 VALUES($1,$2,$2,''::bytea,0,1000000)",
                &[&(base + i), &hash],
            )
            .await?;
        store
            .client
            .execute(
                "INSERT INTO public.canonical_blocks(height,block_hash,metadata_complete)
                 VALUES($1,$2,true)",
                &[&(base + i), &hash],
            )
            .await?;
        block_hashes.push(hash);
    }
    store
        .client
        .execute(
            "INSERT INTO public.block_index_state(singleton,start_height,imported_through,checkpoint_height,checkpoint_hash,source)
             VALUES(true,0,$1,$1,$2,'test')
             ON CONFLICT(singleton) DO UPDATE SET start_height=0,imported_through=$1,
               checkpoint_height=$1,checkpoint_hash=$2,source='test'",
            &[&(base + 1), &block_hashes[1]],
        )
        .await?;

    let app_name = format!("GraphQL-IdxApp-{}", u128::from_le_bytes(nonce));
    let shape_name = format!("GraphQL-IdxShape-{}", u128::from_le_bytes(nonce));
    let specs: Vec<(i16, i64, i32, bool, &[u8], Vec<(&str, &str)>)> = vec![
        (
            0,
            0,
            0,
            false,
            &recipient,
            vec![(app_name.as_str(), "red"), (shape_name.as_str(), "square")],
        ),
        (
            0,
            0,
            1,
            false,
            &recipient,
            vec![(app_name.as_str(), "blue"), (shape_name.as_str(), "square")],
        ),
        (
            1,
            0,
            1,
            false,
            &other_recipient,
            vec![(app_name.as_str(), "red"), (shape_name.as_str(), "circle")],
        ),
        (
            1,
            1,
            0,
            true,
            &recipient,
            vec![(app_name.as_str(), "blue"), (shape_name.as_str(), "square")],
        ),
        (
            0,
            1,
            1,
            false,
            &other_recipient,
            vec![(app_name.as_str(), "red"), (shape_name.as_str(), "square")],
        ),
    ];
    let mut keys = Vec::new();
    let mut object_ids = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        let (kind, height_offset, position, use_other_owner, target, tags) = spec;
        let id = crate::sha256(&[&nonce, &[index as u8], b"index-object"]).to_vec();
        let owner_address = if *use_other_owner {
            other_owner.clone()
        } else {
            owner.clone()
        };
        let target = target.to_vec();
        let key: i64 = store
            .client
            .query_one(
                "INSERT INTO public.objects(id,kind,metadata_complete,signature,anchor,owner_address,target,data_size,content_type,signature_type,quantity,reward,indexed_at)
                 VALUES($1,$2,true,$1,''::bytea,$3,$4,123,'text/plain',1,1234567890123,1,1000000) RETURNING key",
                &[&id, kind, &owner_address, &target],
            )
            .await?
            .get(0);
        keys.push(key);
        object_ids.push(URL_SAFE_NO_PAD.encode(&id));
        let location: Option<i64> = if *kind == 1 {
            let offset = 1000 * i64::try_from(index)?;
            Some(
                store
                    .client
                    .query_one(
                        "INSERT INTO public.item_locations(object_key,parent_key,root_key,path,item_offset,item_size,data_offset)
                         VALUES($1,$2,$2,ARRAY[$3::bigint]::numeric[],$3::bigint,500,100) RETURNING key",
                        &[&key, &keys[0], &offset],
                    )
                    .await?
                    .get(0),
            )
        } else {
            None
        };
        let height = base + height_offset;
        store
            .client
            .execute(
                "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id,location_key)
                 VALUES($1,$2,$3,$4,$5,$6)",
                &[&key, &height, position, kind, &id, &location],
            )
            .await?;
        insert_object_tags(&store, key, tags).await?;
    }

    let dir = tempfile::tempdir()?;
    let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
    let build_config = TagIndexBuildConfig {
        paths: paths.clone(),
        batch_size: 256,
        segment_max_docs: 100,
        hot_segments: 2,
        delta_compact_threshold: 2,
    };
    build_or_catch_up_tag_index(&store.client, &build_config).await?;
    let manifest = TagIndexManifest::load_or_init(&paths)?;
    ensure!(
        manifest.stable_height == base + 1,
        "unexpected stable height {}",
        manifest.stable_height
    );
    ensure!(
        manifest.watermark_object_key >= keys[4],
        "indexed fixture was not covered by the watermark"
    );

    let tip_offset: i64 = 2;
    let tip_id = crate::sha256(&[&nonce, b"index-tip"]).to_vec();
    let tip_key: i64 = store
        .client
        .query_one(
            "INSERT INTO public.objects(id,kind,metadata_complete,signature,anchor,owner_address,target,data_size,content_type,signature_type,quantity,reward,indexed_at)
             VALUES($1,0,true,$1,''::bytea,$2,$3,123,'text/plain',1,1234567890123,1,1000000) RETURNING key",
            &[&tip_id, &owner, &recipient],
        )
        .await?
        .get(0);
    store
        .client
        .execute(
            "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id,location_key)
             VALUES($1,$2,0,0,$3,NULL)",
            &[&tip_key, &(base + tip_offset), &tip_id],
        )
        .await?;
    insert_object_tags(
        &store,
        tip_key,
        &[(app_name.as_str(), "red"), (shape_name.as_str(), "square")],
    )
    .await?;

    let late_id = crate::sha256(&[&nonce, b"index-late"]).to_vec();
    let late_key: i64 = store
        .client
        .query_one(
            "INSERT INTO public.objects(id,kind,metadata_complete,signature,anchor,owner_address,target,data_size,content_type,signature_type,quantity,reward,indexed_at)
             VALUES($1,0,true,$1,''::bytea,$2,$3,123,'text/plain',1,1234567890123,1,1000000) RETURNING key",
            &[&late_id, &owner, &recipient],
        )
        .await?
        .get(0);
    store
        .client
        .execute(
            "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id,location_key)
             VALUES($1,$2,2,0,$3,NULL)",
            &[&late_key, &base, &late_id],
        )
        .await?;
    insert_object_tags(
        &store,
        late_key,
        &[(app_name.as_str(), "blue"), (shape_name.as_str(), "square")],
    )
    .await?;
    ensure!(
        tip_key > manifest.watermark_object_key && late_key > manifest.watermark_object_key,
        "tip or late object did not exceed the watermark"
    );

    store
        .client
        .execute(
            "UPDATE public.objects SET metadata_complete=false WHERE key=$1",
            &[&keys[4]],
        )
        .await?;
    store
        .client
        .execute(
            "UPDATE public.blocks SET timestamp=NULL WHERE height=$1",
            &[&(base + 1)],
        )
        .await?;

    let handle = Arc::new(TagIndexHandle::new(paths.clone()));
    let mut db = Arc::new(RequestDb {
        source: None,
        tag_search_enabled: true,
        filter_indexes_enabled: false,
        tag_index: None,
        connection: Mutex::new(Some(store)),
        remaining_bytes: AtomicUsize::new(MAX_RESULT_BYTES),
    });
    let schema = schema();
    let owner_key = URL_SAFE_NO_PAD.encode(&public_key);
    let recipient_b64 = URL_SAFE_NO_PAD.encode(&recipient);
    let other_recipient_b64 = URL_SAFE_NO_PAD.encode(&other_recipient);
    let sql_results = run_tag_index_parity_suite(
        &schema,
        &db,
        &app_name,
        &shape_name,
        &owner_key,
        &recipient_b64,
        &other_recipient_b64,
        &object_ids[0],
        base,
    )
    .await?;
    Arc::get_mut(&mut db).unwrap().tag_index = Some(handle);
    let index_results = run_tag_index_parity_suite(
        &schema,
        &db,
        &app_name,
        &shape_name,
        &owner_key,
        &recipient_b64,
        &other_recipient_b64,
        &object_ids[0],
        base,
    )
    .await?;
    ensure!(
        sql_results == index_results,
        "tag index GraphQL results differ from SQL path:\nsql={sql_results:#?}\nindex={index_results:#?}"
    );

    let tip_id = URL_SAFE_NO_PAD.encode(&tip_id);
    let late_id = URL_SAFE_NO_PAD.encode(&late_id);
    let shape_page = query(
        &schema,
        &db,
        TAG_PAGE_QUERY,
        json!({
            "tags": [{"name": shape_name, "values": ["square"]}],
            "sort": "HEIGHT_ASC",
            "first": 100
        }),
    )
    .await?;
    ensure!(
        ids(&shape_page["transactions"])
            == vec![
                object_ids[0].clone(),
                object_ids[1].clone(),
                late_id.clone(),
                tip_id.clone()
            ],
        "expected indexed, tip, and late objects in merged order"
    );
    let red_page = query(
        &schema,
        &db,
        TAG_PAGE_QUERY,
        json!({
            "tags": [{"name": app_name, "values": ["red"]}],
            "sort": "HEIGHT_ASC",
            "first": 100
        }),
    )
    .await?;
    ensure!(
        ids(&red_page["transactions"])
            == vec![object_ids[0].clone(), object_ids[2].clone(), tip_id.clone()],
        "expected indexed bundle item and tip object in merged order"
    );

    db.store()
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?
        .client
        .batch_execute("ROLLBACK")
        .await?;
    Ok(())
}
