# Security policy

Please do not report security problems in public issues.

Use GitHub's private vulnerability reporting: open the **Security** tab of the repository and choose **Report a vulnerability**.

## Supported versions

Tugra is in the 0.x series. Only the latest release receives security fixes. A fix is published as a new patch release (for example 0.1.1), and it is announced in the release notes and in a security advisory. There are no fixes for older 0.x versions: upgrade to the latest release. While the major version is 0, an upgrade can change the API, the token claims or the configuration format, which the release notes say.

When 1.0 is released, this file will name the versions that are supported next to the latest one.

You can see the running version with `tugra --version` and in the first log line.
