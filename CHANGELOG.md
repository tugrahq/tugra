# Changelog

## [0.1.1](https://github.com/tugrahq/tugra/compare/v0.1.0...v0.1.1) (2026-12-18)


### Bug Fixes

* write out line breaks in request values before logging them ([#77](https://github.com/tugrahq/tugra/issues/77)) ([208f6c9](https://github.com/tugrahq/tugra/commit/208f6c9b30f8f779f47a5cbf435acaf50cbc50c0))

## 0.1.0 (2026-12-18)


### Features

* add --version flag and upgrade test against the previous release ([#72](https://github.com/tugrahq/tugra/issues/72)) ([025c6bf](https://github.com/tugrahq/tugra/commit/025c6bfc85126c5c6da63e6008526bc4404278a1))
* add clients with hashed secrets and roles ([#40](https://github.com/tugrahq/tugra/issues/40)) ([0d1aee5](https://github.com/tugrahq/tugra/commit/0d1aee5a79b9f0ac1490d3454d183d72a7af3ff1))
* add direct sign-in API and sessions ([#45](https://github.com/tugrahq/tugra/issues/45)) ([849c743](https://github.com/tugrahq/tugra/commit/849c743144946f3bf7a4ecd6ab0a553d1bdd37aa))
* add management audience and escalation rules ([#48](https://github.com/tugrahq/tugra/issues/48)) ([e3f8766](https://github.com/tugrahq/tugra/commit/e3f8766d346d67dbbd37680463493609055b68ca))
* add management endpoints and OpenAPI document ([#49](https://github.com/tugrahq/tugra/issues/49)) ([12ecb51](https://github.com/tugrahq/tugra/commit/12ecb51b37229288a661763012c6b837b5c83d84))
* add metrics, an example backend and an installation guide ([#55](https://github.com/tugrahq/tugra/issues/55)) ([e4fc44d](https://github.com/tugrahq/tugra/commit/e4fc44d91bfa507ba9b80c9eeac94d71f7a07d73))
* add permissions, roles and role assignment ([#39](https://github.com/tugrahq/tugra/issues/39)) ([f6382ac](https://github.com/tugrahq/tugra/commit/f6382ac0f4ccdf9f32f202a718627f5de55a8b77))
* add PostgreSQL connection, migrations, readiness and Docker image ([#33](https://github.com/tugrahq/tugra/issues/33)) ([a1ccf1f](https://github.com/tugrahq/tugra/commit/a1ccf1f9c9e1daa5a3487193e478e95cefc4c847))
* add rate limiting and temporary lockout for sign-in ([#47](https://github.com/tugrahq/tugra/issues/47)) ([7fd3e31](https://github.com/tugrahq/tugra/commit/7fd3e31cfcbb21c735ec3bc0ea4010bc71a766aa))
* add refresh tokens, sign-out and password change ([#46](https://github.com/tugrahq/tugra/issues/46)) ([9f54fce](https://github.com/tugrahq/tugra/commit/9f54fcec1f50d67d7287ca0481b7b8d07d81fb0e))
* add service skeleton with configuration and health endpoint ([#29](https://github.com/tugrahq/tugra/issues/29)) ([2f12d9c](https://github.com/tugrahq/tugra/commit/2f12d9c4a848b0c23693d4fef19634817c4a3d89))
* add signing keys, JWKS and discovery ([#43](https://github.com/tugrahq/tugra/issues/43)) ([b6d924c](https://github.com/tugrahq/tugra/commit/b6d924cd9eebda88626eb9e95908c431128e5dd8))
* add tenants, system realm and initial administrator ([#34](https://github.com/tugrahq/tugra/issues/34)) ([32ed3c5](https://github.com/tugrahq/tugra/commit/32ed3c5e3af65ad651c83f2b8274611e3e94c9bb))
* add user profiles, lifecycle and bounded password hashing ([#38](https://github.com/tugrahq/tugra/issues/38)) ([9b18ce8](https://github.com/tugrahq/tugra/commit/9b18ce8d88f7ec07e0cf9e08f773f522d4f134f5))
* apply the configuration file with ownership rules ([#54](https://github.com/tugrahq/tugra/issues/54)) ([4211ff4](https://github.com/tugrahq/tugra/commit/4211ff461df8ef779e23465bf8d997f334fa95cf))
* issue client_credentials access tokens ([#44](https://github.com/tugrahq/tugra/issues/44)) ([2b50d15](https://github.com/tugrahq/tugra/commit/2b50d154d12aef7dc2a15e88c90605d113884225))
* read and validate the configuration file ([#52](https://github.com/tugrahq/tugra/issues/52)) ([02612b0](https://github.com/tugrahq/tugra/commit/02612b0ff3dce8a6eca5343676f8efe71a5300fd))
* record audit events ([#50](https://github.com/tugrahq/tugra/issues/50)) ([5847096](https://github.com/tugrahq/tugra/commit/5847096c00e1771ca89345588f2c8bf75efbe797))
* record audit events ([#51](https://github.com/tugrahq/tugra/issues/51)) ([19b495d](https://github.com/tugrahq/tugra/commit/19b495da01651d26b5b9992e3e92500ef4679338))
* rotate signing keys and delete retired keys ([#66](https://github.com/tugrahq/tugra/issues/66)) ([9ec479a](https://github.com/tugrahq/tugra/commit/9ec479a8b9dc7166d411321ae8a08b0a2ae028f0))


### Bug Fixes

* answer 409 when the last system administrator would be removed ([#63](https://github.com/tugrahq/tugra/issues/63)) ([714b42b](https://github.com/tugrahq/tugra/commit/714b42bcf60cb257b7c5cb422885f6cb969ff36b))
* delete old sessions and answer 503 busy on lock timeout ([#70](https://github.com/tugrahq/tugra/issues/70)) ([cd42931](https://github.com/tugrahq/tugra/commit/cd42931b14630e8d9ed0cdcb30c0ea2f8e03fe61))
* **deps:** update module go.yaml.in/yaml/v3 to v4 ([#53](https://github.com/tugrahq/tugra/issues/53)) ([5350b45](https://github.com/tugrahq/tugra/commit/5350b45b5f0d306ebd61d6c41c57079f4512311c))
* **deps:** update module golang.org/x/crypto to v0.59.0 [security] ([#35](https://github.com/tugrahq/tugra/issues/35)) ([8a914c2](https://github.com/tugrahq/tugra/commit/8a914c204e32631a5bf8dd756e1382d6e0aa07a7))
* **deps:** update module golang.org/x/crypto to v0.61.0 ([#41](https://github.com/tugrahq/tugra/issues/41)) ([de11ccc](https://github.com/tugrahq/tugra/commit/de11ccc6dcdfb1256ae2c3238490090de811a454))
* **deps:** update module golang.org/x/text to v0.45.0 ([#36](https://github.com/tugrahq/tugra/issues/36)) ([d756023](https://github.com/tugrahq/tugra/commit/d756023db2c9ef9c818ffb1631f8497e3c6b4b1f))
* key rate limit counters with an HMAC instead of an unsalted hash ([#65](https://github.com/tugrahq/tugra/issues/65)) ([d1f04b1](https://github.com/tugrahq/tugra/commit/d1f04b19ae87bd240d930c4cc8a011f8e5e44974))
