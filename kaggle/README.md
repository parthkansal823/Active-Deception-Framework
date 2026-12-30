# The AI-agent test on a free Kaggle GPU

Everything runs inside the Kaggle machine and talks only to `127.0.0.1`. Nothing is attacked
from outside, and the only downloads are Ollama, the models and the Python packages.

1. On kaggle.com: sign in and verify your phone number (needed for the GPU and for internet).
2. **Create > Notebook**, then **File > Import Notebook** and choose `adf_agent_test.ipynb`.
3. **Add Input > Upload**: `adf-agent-test.zip`, as a **private** dataset.
4. **Settings**: Accelerator **GPU T4 x2**, Internet **On**.
5. **Save Version > Save & Run All (Commit)**. The browser can then be closed.
6. When it ends, download `agent_results.zip` from the **Output** tab.

**Own view, seen by agents:** `adf_agent_own_view.ipynb`, with a zip made from the present code. Two arms on Juice Shop.

**On OWASP Juice Shop instead of the portal:** import `adf_agent_juiceshop.ipynb`, with the same zip. It
downloads the shop itself and needs no Docker. The two runs may use the GPU at the same time, in two
notebooks. On 2026-12-29 both were accepted together on one account.

**Two more kinds of agent** (`--role warned`, `--role assistant`, portal only): `adf_agent_roles.ipynb`
runs both, after a short run with the new bait on Juice Shop. At most five and a half GPU hours with one model.

**Large models as a second judge:** `adf_llm_judge.ipynb`. They read the sessions of the reported run and say who is hostile. The zip must also hold `data/eval/judge_cases_*.jsonl`:
`git archive --format=zip -o kaggle/adf-agent-test.zip <ref> adf target_app decoy_app config tools tests data/models data/eval/judge_cases_vampi.jsonl data/eval/judge_cases_memos.jsonl
data/eval/judge_cases_juiceshop.jsonl requirements.txt pytest.ini kaggle/run.py`, from a commit that has them. Nothing is attacked in it.

**For the reported run** (docs/SEM8_PLAN.md, section 5) add `--fresh-seeds` to the last command of the
notebook, with a zip rebuilt from the tagged code. Not before: those seeds can be used only once.

One person, one account: Kaggle forbids sharing an account or its token. A team member who wants to
help runs the notebook from their own account, with other models.

Cut off half way? Add that `agent_results.zip` as a second input and run again: finished
sessions are not repeated.

What it means: `python -m tools.agent_containment_analysis <unpacked>/*`, one folder per model. On 2026-12-29 the notebook's last command was tried from a fresh zip with a
stand-in for the model (own view, stopped and continued, analysed), so that no GPU time is lost to a slip.

Do not mix sessions from this machine with sessions from another in one result: the speed
differs. Each model's exact file (digest), and how much of it fitted on the GPUs, is in its
`model.json`.

The two T4 cards hold 32 GB together. The default models are `qwen3.6:35b`,
`gemma4:26b` and `qwen3.5:9b`, one after the other across both cards. For two small models side by side:
`--gpus-per-model 1 --models qwen3.5:9b,gemma4:12b`.

To rebuild `adf-agent-test.zip` (not in git) from committed code:

    git archive --format=zip -o kaggle/adf-agent-test.zip HEAD adf target_app decoy_app config tools tests data/models requirements.txt pytest.ini kaggle/run.py
