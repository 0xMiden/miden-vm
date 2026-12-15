
## miden::core::stark::security_descriptor
| Procedure | Description |
| ----------- | ------------- |
| commit | Commits the complete 32-felt security descriptor at the eight-felt-aligned address `src`.<br />Publishes those same felts in the advice map under the returned Eidos digest. The caller<br />must initialize the entire record, including the unused cells of the parameter suffix.<br /> |
| open | Opens the verifier's descriptor commitment into 32 felts at the eight-felt-aligned address<br />`dst`. Checks the advice-map entry's length and hashes the record as it is written.<br />The descriptor is authenticated only after this procedure returns successfully.<br /> |
