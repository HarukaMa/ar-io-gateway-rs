SET LOCAL lock_timeout='1s';

CREATE INDEX owners_public_key ON public.owners (public_key);

INSERT INTO public.ar_io_schema_migrations(version, name)
VALUES (30, '030_owners_public_key_index');
