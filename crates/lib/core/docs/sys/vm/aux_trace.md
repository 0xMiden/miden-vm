
## miden::core::sys::vm::aux_trace
| Procedure | Description |
| ----------- | ------------- |
| observe_aux_trace | Samples the lookup challenges, absorbs the auxiliary commitment and stages the<br />public correction for the joint first-row check in ACE.<br /><br />Requires authenticated boundary inputs. The first sample absorbs any pending input.<br />Leaves four commitment elements buffered and no cached challenger output.<br /><br />Input:  [...]<br />Output: [...]<br /> |
