# SolCard Claude gateway model catalog

The `models.catalog` source for the SolCard claude-gateway (CLIProxyAPI). It lists the Claude models the gateway routes, plus upstream's `codex-*` and `antigravity` sections for the other accounts it holds (a provider without a section here loses all its models), so a new model ships by editing `models.json` here instead of waiting for `router-for-me/models`. The gateway reloads it every 3 hours, or at once via `POST /v0/management/models/refresh`.
