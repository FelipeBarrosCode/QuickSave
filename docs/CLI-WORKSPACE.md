# Native workspace CLI

`quicksave workspace --data-dir /absolute/workspace --home /absolute/home`
opens one persistent JSON-lines session. It uses `WorkspaceService` and the
same `Request`, `WorkspaceProofs`, and `TicketStore` as the desktop gateway.
The CLI implements only terminal transport. Storage is the active No Land fork.

Each input line is a JSON object, limited to 1 MiB. Each output line contains
either `result` or `error`. Requests execute in input order.

```json
{"method":"query","query":"provider_types","params":{}}
{"method":"query","query":"dashboard","params":{}}
{"method":"prepare","action":"preview_delete","params":{"providerId":"PROVIDER","appId":"APP","entireApplication":true}}
```

`prepare` returns a `ticketId` and a human-readable `confirmation`. Sending
`execute` explicitly approves that exact request:

```json
{"method":"execute","ticket_id":"RETURNED-TICKET-UUID"}
```

Tickets are single-use and scope-bound. Execution takes no replacement params.
For deletion, the result of executing `preview_delete` is the frozen preview;
prepare and execute `delete_cloud` using that preview ID and its dependency
acknowledgement. Restore and batch upload similarly use their native previews.
Action and query names/parameters are those in the desktop workspace API.
Secrets are supplied only over stdin when required by provider connection;
repository keys stay in the native vault. `export_recovery_key` writes an
explicit external recovery file using the same native path checks as the UI.

```json
{"method":"query","query":"operation","params":{"operationId":"OPERATION"}}
{"method":"shutdown"}
```

Keep stdin open until asynchronous operations finish. Shutdown refuses while
native work or durable finalization is active. EOF attempts shutdown; refusal
exits unsuccessfully and leaves recovery to the native operation journal, never
reporting cancellation or successful completion.

Development uses `--isolated` with temporary absolute workspace/home paths. This
disables host discovery and uses an ephemeral memory vault. It is not persistent
provider configuration. No test accesses the user's real workspace or vault.

The previous `init`, `backup`, `list`, and `restore` commands targeted a separate
local preview format. They and the `quicksave-client`, `quicksave-engine`, and
`quicksave-content` implementations are retired; no fallback or automatic format
migration is provided.
