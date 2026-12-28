SET LOCAL lock_timeout='1s';

ALTER TABLE public.graphql_index_state
    ADD COLUMN backfill_after bigint NOT NULL DEFAULT 0 CHECK (backfill_after >= 0);

INSERT INTO public.ar_io_schema_migrations(version, name)
VALUES (29, '029_graphql_prepare_cursor');
