
## miden::core::stark::security_descriptor
| Procedure | Description |
| ----------- | ------------- |
| commit | Commits the twelve estimator fields in stack order followed by the verified layout tag.<br />Publishes these thirteen felts in the advice map under the returned Eidos digest.<br /> |
| open | Opens a descriptor commitment. The caller supplies the digest returned by the verifier.<br />Its advice-map entry must have the v1 length and hash to that digest.<br /> |
