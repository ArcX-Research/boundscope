# Read a result

For `check` and `retest`, exit **0** means `no_errors_observed` and **1**
means `findings_observed`. A finding keeps exit **1** even if a later case
times out or the run is cancelled. Always read `execution` (`complete`,
`incomplete` or `cancelled`) alongside `outcome`. Exit **2** covers incomplete
checks without findings and command errors. [Agent mode](agents.md#use-the-cli-with-an-ai-agent)
distinguishes usage and setup errors with two additional codes.

| `outcome` | Meaning |
| --- | --- |
| `findings_observed` | A sanitizer reported at least one error. |
| `no_errors_observed` | Every required profile ran with verified controls, and every case finished without a report. |
| `incomplete` | No finding was recorded and the check could not finish with verified evidence. This includes a failed build or control, an unfinished case, an unsupported required profile or cancellation. Never a pass. |

## Case status

Before a profile's cases run, Boundscope builds a small program of its own with
the same flags and runs it in the same environment. Its known faults must be
reported and its correct run must stay quiet. If not, the profile is
`instrument_unverified`. Its cases still run, and the result cannot be clean.

| Case `status` | Meaning |
| --- | --- |
| `no_error_observed` | Exit code 0, no sanitizer report in the channel or printed output, and any declared standard output digest matched. |
| `sanitizer_error` | A sanitizer reported. `reported_by` is `process`, `descendant` or `process_and_descendant`. A process the case started can report even when the case itself exited 0. |
| `execution_failed` | The `reason` is `nonzero_exit`, `signal`, `sanitizer_exit_without_report` (exit code 97 and no report), `unparsed_report`, [`stdout_mismatch`](targets.md#check-expected-output), or `report_outside_channel` (the case printed the header of a sanitizer report, as described in [Important limits](limits.md)). |
| `sanitizer_log_incomplete` | The sanitizer reports could not be read within their limits. The `reason` is `too_many_reports` (more than 16), `report_too_large`, `report_unreadable` or `unexpected_log_entry`. |
| `timed_out`, `output_limit`, `descendants_terminated`, `descendants_escaped`, `output_incomplete`, `cancelled`, `supervisor_error` | The supervisor stopped the process, or could not observe all of it. |

## Findings

A finding has a `sanitizer`, a `kind` from a fixed list (anything else is
`unrecognized`), a candidate `cwe`, a `location`, a `stack`, and a
`fingerprint`. The fingerprint is made of the sanitizer, the kind and the
first three project frames on the stack, using their function names and a
placeholder for each missing name. With no project frames the first three
available function names are used and the case cannot be compared. Line
numbers do not enter the fingerprint.
Boundscope disables ordinary inlining to make those frames more stable.
Two faults of the same kind on the same call path can share a fingerprint.
The summary groups matching fingerprints by location within each profile.
Check each location before deciding whether a defect persists.

Boundscope checks function and file names before saving a finding. A
function must be spelled like a C or C++ name, and a file must be one the
target declares. When a symbolizer supplies only a basename, it must match
one declared file and a line in range. An external header with the same name
and an overlapping line number can still be misattributed. Boundscope drops
invalid values and lists those fields in `rejected_fields`. Frames outside
your project carry a function name and no path.

## Retest comparisons

| Retest `observation` | Meaning |
| --- | --- |
| `earlier_diagnostic_not_observed` | The case reported before and finished without a report now. |
| `same_diagnostic_persists` | Exactly the earlier fingerprints were reported again. |
| `different_diagnostic_observed` | The two nonempty fingerprint sets have no members in common. |
| `diagnostic_persists_and_set_changed` | At least one fingerprint recurred and the set changed. |
| `new_diagnostic_observed` | The case was quiet before and reports now. |
| `no_diagnostic_in_either_execution` | Quiet in both runs. |
| `incomplete_evidence` | The case failed or did not finish, controls were unverified, or a finding lacked a stack frame in your project. A [mismatched output](targets.md#check-expected-output) in either run also prevents comparison. |

Beside the observation, each case has three lists of reported fingerprints.

| List | Fingerprints |
| --- | --- |
| `no_longer_observed` | Reported in the baseline and not in this run. |
| `still_observed` | Reported in both runs. |
| `newly_observed` | Reported in this run and not in the baseline. |

A case stops at its first report. A fingerprint that is new may have been
reachable all along, and one that is no longer observed is not shown to be
fixed. With `incomplete_evidence` all three lists are empty.

`comparison.baseline` describes the baseline when the report was read.
If it is `verified`, the report under `baseline_report_id` passed verification
and yielded exactly this comparison. If it is `absent` or `unreadable`,
Boundscope checked the comparison against the retest's own evidence only.

## Limitations

Every result lists the limits that apply to that check.

| `limitations` code | Meaning |
| --- | --- |
| `declared_inputs_only` | Only the registered cases ran. Other inputs and code they did not reach are not covered. |
| `leaks_not_checked`, `data_races_not_checked`, `uninitialized_reads_not_checked` | No profile of the run checks for this. |
| `controls_are_spot_checks` | The controls showed that known faults were reported in this run. They do not show that every kind of error is detected. |
| `controls_failed` | A control did not behave as expected. Nothing seen under the profile supports a clean result. |
| `profile_unsupported`, `profile_not_run` | The named profile cannot run in this version, or the run ended before it started. |
| `not_sandboxed`, `isolation_unavailable` | Programs ran with your account's permissions. |
| `report_channel_not_isolated`, `source_can_disable_instruments` | See [Important limits](limits.md). |
| `toolchain_identity_partial` | Fingerprints cover the compiler, the driver it runs and the registered tools. Headers and libraries remain unchecked. |
| `output_bounded` | A stream that reached its capture limit is marked `truncated`. |

[Read a saved run](evidence.md) · [Understand the limits](limits.md) · [All guides](README.md)
