# Application integration fixtures

The [Wasm integration tests](../../src/tests/plugins/apps.rs) use guests built locally against the engine's [WIT](../../wit/app.wit). Follow [the contributor guide](../../CONTRIBUTING.md#validate-changes) to build them. The [bindings crate](bindings/src/lib.rs) generates the shared ABI for all four guests. Keep the suite independent of other checkouts and downloads of application packages.

| Guest | Engine behavior exercised |
| --- | --- |
| [Probe](test_app/) | Deliberate failures and sandbox enforcement |
| [Notes](notes/) | Installation, migrations, recovery, private attachments, sessions and jobs with the [test provider](thing/) |
| [Media Workshop](media-workshop/) | Ownership and cleanup of stored conversion results after restart |
| [Postboard](rustpost-demo/) | Publishing and access controls with unavailable converters |

The media and feed tests call handlers directly. Notes retains its private template and a public stylesheet for page and recovery checks. Maintain the complete applications, interactive [Playground](https://github.com/csd113/RustHost-Apps/blob/main/playground/README.md) and operator guides in [RustHost-Apps](https://github.com/csd113/RustHost-Apps).
