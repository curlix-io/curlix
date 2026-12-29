# Generic gRPC proxy example

`curlix.yaml` runs one gRPC listener (`127.0.0.1:18082`) in front of
an upstream gRPC service (`127.0.0.1:50051`): a read-only caller, a
writer whose write methods are held for local approval, and response
masking (entities + field number 3). See `docs/grpc-listener.md`.

```bash
DEMO_READER_TOKEN=<redacted>
DEMO_WRITER_TOKEN=<redacted>
DEMO_APPROVER_TOKEN=<redacted>
curlix agent --config examples/grpc-listener/curlix.yaml
```

Callers send `authorization: Bearer <caller token>` metadata. Held
writes are approved via the approver API on `127.0.0.1:18083`
(`GET /_curlix/statements`, `POST /_curlix/statements/{id}/approve`).
