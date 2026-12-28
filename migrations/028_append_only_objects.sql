SET LOCAL lock_timeout='1s';
LOCK TABLE public.objects, public.block_transactions, public.canonical_placements,
    public.canonical_blocks IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE public.pending_block_transactions (
    block_hash bytea NOT NULL,
    block_height bigint NOT NULL,
    position integer NOT NULL CHECK (position >= 0),
    id bytea NOT NULL CHECK (octet_length(id) = 32),
    PRIMARY KEY (block_hash, position),
    FOREIGN KEY (block_height, block_hash)
        REFERENCES public.canonical_blocks (height, block_hash) ON DELETE CASCADE
);
CREATE INDEX pending_block_transactions_height
    ON public.pending_block_transactions (block_height, position);
CREATE INDEX pending_block_transactions_id
    ON public.pending_block_transactions (id);

-- Move incomplete L1 stubs into pending staging before deleting them from objects.
INSERT INTO public.pending_block_transactions (block_hash, block_height, position, id)
SELECT bt.block_hash, cb.height, bt.position, o.id
FROM public.objects o
JOIN public.block_transactions bt ON bt.object_key = o.key
JOIN public.blocks b ON b.hash = bt.block_hash
JOIN public.canonical_blocks cb ON cb.height = b.height AND cb.block_hash = b.hash
WHERE o.kind = 0 AND NOT o.metadata_complete
ON CONFLICT (block_hash, position) DO NOTHING;

DELETE FROM public.canonical_placements p
USING public.objects o
WHERE p.object_key = o.key AND o.kind = 0 AND NOT o.metadata_complete;
DELETE FROM public.block_transactions bt
USING public.objects o
WHERE bt.object_key = o.key AND o.kind = 0 AND NOT o.metadata_complete;
DELETE FROM public.objects o
WHERE o.kind = 0 AND NOT o.metadata_complete;

DROP INDEX public.objects_pending_status;

INSERT INTO public.ar_io_schema_migrations(version, name) VALUES (28, '028_append_only_objects');
