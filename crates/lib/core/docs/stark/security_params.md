
## miden::core::stark::security_params
| Procedure | Description |
| ----------- | ------------- |
| commit | Commits all 40 security parameters at the eight-felt-aligned address `src` and publishes<br />the same range under the returned digest in the advice map. The caller must initialize the<br />complete record, including the unused schedule slots and reserved field.<br /><br />Inputs:  [src, ...]<br />Outputs: [commitment(4), ...]<br /> |
| open | Opens a security parameter commitment at the eight-felt-aligned address `dst`.<br />Authenticates all five blocks against the supplied digest. The estimators separately<br />check the supported parameter envelope after this procedure returns.<br /><br />Inputs:  [commitment(4), dst, ...]<br />Outputs: [...]<br /> |
