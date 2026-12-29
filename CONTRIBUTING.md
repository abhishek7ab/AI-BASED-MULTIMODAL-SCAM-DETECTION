# Contributing

This repository is a fork of the original collaborative academic project. See the [upstream repository](https://github.com/GaneshDeshmukh05/AI-BASED-MULTIMODAL-SCAM-DETECTION) and [team responsibilities](docs/TEAM_RESPONSIBILITIES.md). Please preserve attribution and confirm that the relevant rights holders permit any new code or data before distributing it. A public repository is not by itself a grant of an open-source license.

## Development workflow

1. Create a feature branch from the current main branch.
2. Follow the [setup guide](docs/SETUP_AND_EXECUTION.md). Use synthetic inputs and keep credentials out of commits.
3. Make one focused change and add a regression test. For the HTTP boundary, run these lightweight checks without model artifacts:

   ```bash
   python -m pip install fastapi httpx python-multipart
   python -m unittest discover -s tests -p test_api_contract.py
   ```

4. For detector or fusion changes, install the full dependencies and run the relevant pytest suites. Record the Python version, tested configuration, and results. Do not claim accuracy without a documented evaluation.
5. Open a pull request with a description, reproduction steps, test results, and known limitations. Submit upstream contributions for the original maintainers to review if appropriate.

## Useful contributions

- Reproducible tests for partial, missing or failed modalities.
- Installation and compatibility improvements.
- Dataset provenance and model evaluation documentation, with permission from dataset owners.
- Privacy-preserving error handling and deployment hardening.

Do not include actual scam victims' information, live malicious links, or unlicensed datasets in examples. Report security concerns privately as described in [SECURITY.md](SECURITY.md).
