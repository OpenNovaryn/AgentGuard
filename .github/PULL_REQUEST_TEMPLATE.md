## What changes for users?

Describe the behavior before and after this change. Link any related issues.

## How did you verify it?

List the commands you ran, observed results and any tests you could not run.
For detection changes, include the rule ID, one positive example and a similar safe case.

## Review checklist

- [ ] Fixtures use synthetic data. I reviewed the diff for credentials and private paths.
- [ ] Scans remain local and read-only. They never run project code or contact discovered endpoints.
- [ ] Regression tests cover the change, including redaction where applicable.
- [ ] I updated affected documentation and translations or explained why no update is needed.
