# Security policy

AppSec Verifier is an early alpha version. Fixes go into `dev` and reach `main` with the next release; there are no maintained older versions.

## Report a vulnerability

Report a vulnerability in the Verifier privately with **Report a vulnerability** on the repository's [Security tab](https://github.com/appsec-foundry/appsec-analyzer/security). If the button is missing, open an issue that asks for a private contact and says nothing about the vulnerability.

Name the version (`appsec-verifier --version`), the impact and the steps to reproduce it. Leave out real credentials and data of tested applications. There is no guaranteed response time.

Of particular interest are ways to make the Verifier contact a host outside the scope, send write requests in safe mode, exceed its limits, reveal credentials, or confirm a finding without the required proof. The [safety rules](README.md#safety) describe the intended behaviour.

## Not covered here

Report a vulnerability the Verifier found in an application to the people responsible for that application, not in this repository. For a failed run, see [Report a problem](README.md#report-a-problem).
