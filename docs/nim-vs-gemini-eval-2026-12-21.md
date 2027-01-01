# nim vs gemini harness eval — 2026-12-21

oz approved eval-first before any routing flip. no routing changed.

## method

- live catalog verified first: nvidia `/v1/models` returned 33 ids; all six candidates + lightning pin exist with exact ids below. catalog ≠ availability, as results show.
- identical bounded agent task per model, temperature 0, same prompt/tools/budget (12 turns max, 90s/request): explore workspace, read files, fix buggy `calc.py` (median-even + slugify edges), run tests, iterate. tools: list_files/read_file/write_file/run_tests. tests verified externally after each run; editing tests forbidden.
- second harder task for models that answered task 1: implement merge_intervals + parse_duration from stubs, 8 tests.
- nvidia requests spaced ≥1.6s (under 40rpm). keys from pool files, never logged. clean failure recorded, no retry-into-oblivion (glm/minimax each timed out in two separate runs).
- eval harness bug caught and fixed mid-run: no pytest on vm, run_tests initially always errored; replaced with plain-python runner and reran everything. first-run numbers discarded except timeout repeats.
- gemini incumbent: exact harness pin not in repo docs; used gemini-3.5-flash, which was degraded tonight (503 high-demand across keys + timeouts, incomplete). gemini-2.5-flash 404 "no longer available to new users". baseline therefore gemini-3.5-flash-lite.

## results

task 1 (fix bugs, 6 tests):

| model | pass | turns | tool calls valid/total | total latency |
|---|---|---|---|---|
| qwen/qwen4-35b-a3b | yes | 4 | 4/4 | 8.7s |
| nvidia/nemotron-3-ultra-550b-a55b | yes | 5 | 5/5 | 9.8s |
| gemini-3.5-flash-lite (baseline) | yes | 7 | 6/6 | 24.6s |
| nvidia/nemotron-3.5-lightning-30b-a3b (control pin) | yes | 8 | 7/8 | 28.4s |
| thinkingmachines/inkling-2-small | yes | 5 | 5/5 | 129.5s |
| z-ai/glm-5.3-flash | no — 90s timeout turn 1 (twice) | 1 | 0/0 | 90.7s |
| minimaxai/minimax-m3.1-flash | no — 90s timeout turn 1 (twice) | 1 | 0/0 | 90.7s |
| stepfun-ai/step-5-preview | no — 90s timeout turn 1 | 1 | 0/0 | 90.8s |
| gemini-3.5-flash | incomplete — 503s + timeouts | 4 | 2/2 | 182.3s |

task 2 (implement from stubs, 8 tests), answerers only:

| model | pass | turns | tool calls valid/total | total latency |
|---|---|---|---|---|
| nvidia/nemotron-3-ultra-550b-a55b | yes | 5 | 5/5 | 8.7s |
| qwen/qwen4-35b-a3b | yes | 5 | 5/5 | 9.5s |
| nvidia/nemotron-3.5-lightning-30b-a3b | yes | 5 | 5/5 | 10.8s |
| gemini-3.5-flash-lite | yes | 6 | 5/5 | 32.8s |
| thinkingmachines/inkling-2-small | yes | 5 | 5/5 | 106.2s |

blind quality judging not needed: objective pass/fail + valid-tool rate separated them; all passers produced correct minimal fixes.

## recommendation

**nim primary for child/routine runs now, gemini stays root until a longer shadow.** evidence: qwen4-35b-a3b and nemotron-3-ultra both 2/2 tasks, 100% valid tool calls, ~9s total vs gemini-lite ~25–33s — roughly 3x faster, free 40rpm lane. but n=2 small tasks, one nvidia key (single point of failure), cloud-functions incident still open, and half the catalog (glm/minimax/step) never answered at all — availability is model-specific and can rot. root runs are the long-context, high-stakes ones; keep gemini there, flip child/routine to qwen (first) / ultra (second), lightning demoted from pin to fallback, inkling too slow despite passing, glm/minimax/step excluded until they answer a probe.

next gate before root flip: shadow week on real harness child runs, measure completion/tool-validity/latency vs gemini, plus a long-context task (these tasks were small-context; root behavior at 100k+ tokens untested).
