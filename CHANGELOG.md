# Changelog

## [1.6.4](https://github.com/tugrahq/tugra/compare/v1.6.3...v1.6.4) (2026-12-31)


### Bug Fixes

* **deps:** update module github.com/zitadel/oidc/v3 to v3.57.1 ([#451](https://github.com/tugrahq/tugra/issues/451)) ([5919a0f](https://github.com/tugrahq/tugra/commit/5919a0f1e58bc28794c662d6d23d8c775cc10e30))

## [1.6.3](https://github.com/tugrahq/tugra/compare/v1.6.2...v1.6.3) (2026-12-30)


### Bug Fixes

* **deps:** update module github.com/russellhaering/gosaml2 to v0.13.0 ([#445](https://github.com/tugrahq/tugra/issues/445)) ([430e69c](https://github.com/tugrahq/tugra/commit/430e69c58ebe23e6416b3914883af9d131ce849e))
* **deps:** update module github.com/russellhaering/goxmldsig to v1.6.2 ([#444](https://github.com/tugrahq/tugra/issues/444)) ([4628f11](https://github.com/tugrahq/tugra/commit/4628f113129ec323bd633b35774147207f693ded))

## [1.6.2](https://github.com/tugrahq/tugra/compare/v1.6.1...v1.6.2) (2026-12-30)


### Bug Fixes

* **deps:** update module github.com/jackc/pgx/v5 to v5.14.1 ([#441](https://github.com/tugrahq/tugra/issues/441)) ([da0a6ed](https://github.com/tugrahq/tugra/commit/da0a6ed80d92a3b368be16589fe865d41cc109bf))

## [1.6.1](https://github.com/tugrahq/tugra/compare/v1.6.0...v1.6.1) (2026-12-29)


### Bug Fixes

* require RSA keys of at least 2048 bits in SAML certificates ([#438](https://github.com/tugrahq/tugra/issues/438)) ([5cb8cca](https://github.com/tugrahq/tugra/commit/5cb8ccabfaf844f90c6065fd42224fc2d9db218f))

## [1.6.0](https://github.com/tugrahq/tugra/compare/v1.5.0...v1.6.0) (2026-12-29)


### Features

* use the Tugra logo and colors in the panel, pages and docs ([#433](https://github.com/tugrahq/tugra/issues/433)) ([de4e6e2](https://github.com/tugrahq/tugra/commit/de4e6e2cb4bf64b62bf39d3eb6be41dc797075ed))


### Bug Fixes

* apply one account linking rule to every identity provider ([#431](https://github.com/tugrahq/tugra/issues/431)) ([a4f0cd1](https://github.com/tugrahq/tugra/commit/a4f0cd1bf8640a11497eb1b87f2a292dc4d735bc)), refs [#428](https://github.com/tugrahq/tugra/issues/428)
* limit which users a login application can sign in ([#434](https://github.com/tugrahq/tugra/issues/434)) ([407630f](https://github.com/tugrahq/tugra/commit/407630fdd924c6b4d741b45a78d350083ab402a5)), refs [#429](https://github.com/tugrahq/tugra/issues/429)
* make asking for a fresh sign-in at an upstream provider reliable ([#430](https://github.com/tugrahq/tugra/issues/430)) ([490ea30](https://github.com/tugrahq/tugra/commit/490ea3076d96646b38a9526f22878c1c7d6fd4ef)), refs [#427](https://github.com/tugrahq/tugra/issues/427)

## [1.5.0](https://github.com/tugrahq/tugra/compare/v1.4.1...v1.5.0) (2026-12-28)


### Features

* ask users for consent to clients that require it ([#425](https://github.com/tugrahq/tugra/issues/425)) ([5e3d8f2](https://github.com/tugrahq/tugra/commit/5e3d8f26286154aff8ab99d96098bd02592fa41d))

## [1.4.1](https://github.com/tugrahq/tugra/compare/v1.4.0...v1.4.1) (2026-12-28)

### Security

This release fixes weaknesses in authentication and authorization of 1.4.0 and earlier: [GHSA-4m8w-wv8x-2xmm](https://github.com/tugrahq/tugra/security/advisories/GHSA-4m8w-wv8x-2xmm). Read the behaviour changes there before you upgrade.


### Bug Fixes

* apply one second step rule to every password entry point ([#417](https://github.com/tugrahq/tugra/issues/417)) ([a85757d](https://github.com/tugrahq/tugra/commit/a85757d50bd0bd760dabb2ad78ded1e753981c2e)), refs [#412](https://github.com/tugrahq/tugra/issues/412)
* check the client of a user token at the management API ([#418](https://github.com/tugrahq/tugra/issues/418)) ([164e997](https://github.com/tugrahq/tugra/commit/164e9973328eef4b9394af514249e884b0fda00c)), refs [#414](https://github.com/tugrahq/tugra/issues/414)
* require every tugra: permission to change delivery and sign-in settings ([#419](https://github.com/tugrahq/tugra/issues/419)) ([8ecc6e9](https://github.com/tugrahq/tugra/commit/8ecc6e904bedd772db069bd93af08127a85d0263))
* start a session only if the sessions of the user did not end meanwhile ([#421](https://github.com/tugrahq/tugra/issues/421)) ([c14dd8e](https://github.com/tugrahq/tugra/commit/c14dd8e7a76104175566598d2241693a0533014e))
* tell the user when wrong second factor codes repeat ([#422](https://github.com/tugrahq/tugra/issues/422)) ([a1e4355](https://github.com/tugrahq/tugra/commit/a1e43552a2d7710ec4c01ee84e94c2b45d362fcd)), refs [#416](https://github.com/tugrahq/tugra/issues/416)

## [1.4.0](https://github.com/tugrahq/tugra/compare/v1.3.0...v1.4.0) (2026-12-28)


### Features

* add German, Spanish, French and Portuguese ([#408](https://github.com/tugrahq/tugra/issues/408)) ([3f04a03](https://github.com/tugrahq/tugra/commit/3f04a03a323a67b68e4da6d0b793b960d94dab50))
* add Russian, Simplified Chinese and Japanese ([#409](https://github.com/tugrahq/tugra/issues/409)) ([d5e06a4](https://github.com/tugrahq/tugra/commit/d5e06a441bdb6a57984346831b5865ed77b79dc4))


### Bug Fixes

* **deps:** update module github.com/jackc/pgx/v5 to v5.14.0 ([#406](https://github.com/tugrahq/tugra/issues/406)) ([24899a6](https://github.com/tugrahq/tugra/commit/24899a67fc3a2a098abfd54645a29e943f357daf))
* use the punctuation of the language on the account page ([#410](https://github.com/tugrahq/tugra/issues/410)) ([1701c93](https://github.com/tugrahq/tugra/commit/1701c93d3469d4fc09679f63891edfd98efcece8))

## [1.3.0](https://github.com/tugrahq/tugra/compare/v1.2.0...v1.3.0) (2026-12-27)


### Features

* built-in pages and emails in English and Turkish ([#402](https://github.com/tugrahq/tugra/issues/402)) ([8661742](https://github.com/tugrahq/tugra/commit/866174250ab73f9339494d41b11ed3f72c50f22f))
* show the admin panel in the language of the user ([#403](https://github.com/tugrahq/tugra/issues/403)) ([3e01860](https://github.com/tugrahq/tugra/commit/3e0186056b360e1da6dbf16f21817517084616c3))
* show the built-in pages and emails in the language of the user ([8661742](https://github.com/tugrahq/tugra/commit/866174250ab73f9339494d41b11ed3f72c50f22f)), refs [#336](https://github.com/tugrahq/tugra/issues/336)


### Bug Fixes

* count only failures at the token endpoint ([#400](https://github.com/tugrahq/tugra/issues/400)) ([8f9d08d](https://github.com/tugrahq/tugra/commit/8f9d08d9350801a91a19a5bcaec0e8c2e42bc90f))

## [1.2.0](https://github.com/tugrahq/tugra/compare/v1.1.0...v1.2.0) (2026-12-27)


### Features

* add personal access tokens ([#362](https://github.com/tugrahq/tugra/issues/362)) ([17820cd](https://github.com/tugrahq/tugra/commit/17820cdd8a43e3640d0d583ad1c944036f2539e0))
* Apple server-to-server notifications (consent revoked, account deleted, email changes) ([#358](https://github.com/tugrahq/tugra/issues/358)) ([a065d04](https://github.com/tugrahq/tugra/commit/a065d04e1a70afff1687f55e3eee53b586661ccd)), refs [#342](https://github.com/tugrahq/tugra/issues/342)
* default roles and allowed domains per identity provider ([#339](https://github.com/tugrahq/tugra/issues/339)) ([#355](https://github.com/tugrahq/tugra/issues/355)) ([ab9d356](https://github.com/tugrahq/tugra/commit/ab9d356dc7f02a6bec2fd569154175452f84f6bb))
* generic OpenID Connect providers in the data model, API and file ([#328](https://github.com/tugrahq/tugra/issues/328)) ([#361](https://github.com/tugrahq/tugra/issues/361)) ([0e45cde](https://github.com/tugrahq/tugra/commit/0e45cdec3f9b934706026a8a30d185d2e4d8fe1c))
* internal/egress, one SSRF-safe HTTP client and dialer ([#347](https://github.com/tugrahq/tugra/issues/347)) ([ee12ea4](https://github.com/tugrahq/tugra/commit/ee12ea43ac3abbe483a171b0757d29bf03af5b85))
* MFA recovery codes ([#351](https://github.com/tugrahq/tugra/issues/351)) ([b9d164d](https://github.com/tugrahq/tugra/commit/b9d164d1a735de1d4c7b61893254cf143ee7208d))
* Microsoft and GitHub as fixed-host sign-in providers ([#343](https://github.com/tugrahq/tugra/issues/343)) ([#368](https://github.com/tugrahq/tugra/issues/368)) ([158183c](https://github.com/tugrahq/tugra/commit/158183cb947d1c37f3d5112cc587bab970d2b363))
* native ID token sign-in for Google and Apple ([#349](https://github.com/tugrahq/tugra/issues/349)) ([d866dc0](https://github.com/tugrahq/tugra/commit/d866dc02c2fe4ac11556d32c0b9f1d86848ee376))
* OpenID Connect Back-Channel Logout ([#324](https://github.com/tugrahq/tugra/issues/324)) ([#352](https://github.com/tugrahq/tugra/issues/352)) ([b583eed](https://github.com/tugrahq/tugra/commit/b583eed4d96abd1a76b7819328a2657970b9c226))
* passkeys (WebAuthn) registration and administrator removal (part a of [#331](https://github.com/tugrahq/tugra/issues/331)) ([#360](https://github.com/tugrahq/tugra/issues/360)) ([4de0bae](https://github.com/tugrahq/tugra/commit/4de0baedd028b53c116815a718fe064c6b4187d0))
* roles-only token claims ([#348](https://github.com/tugrahq/tugra/issues/348)) ([21db930](https://github.com/tugrahq/tugra/commit/21db9303934e7faa3ad6daa79625ab56d7c817dc))
* SAML identity provider data model, signing keys and management API (part a of [#334](https://github.com/tugrahq/tugra/issues/334)) ([#382](https://github.com/tugrahq/tugra/issues/382)) ([e743e3f](https://github.com/tugrahq/tugra/commit/e743e3f8282548598ff35c9cf3ec2c8a57912a20))
* SAML identity provider single sign-on, assertion signing, panel and guides (part b of [#334](https://github.com/tugrahq/tugra/issues/334)) ([#389](https://github.com/tugrahq/tugra/issues/389)) ([23d5dc4](https://github.com/tugrahq/tugra/commit/23d5dc4c74f40e51322b453bcf250b46f3a0513b))
* SAML metadata of Tugra, panel screen and guides (part c of [#329](https://github.com/tugrahq/tugra/issues/329)) ([#376](https://github.com/tugrahq/tugra/issues/376)) ([4b73abc](https://github.com/tugrahq/tugra/commit/4b73abc8569991d6cc57a0c4e414699f3240acf6))
* SAML metadata of Tugra, panel screen and guides for Entra ID and AD FS (part c of [#329](https://github.com/tugrahq/tugra/issues/329)) ([4b73abc](https://github.com/tugrahq/tugra/commit/4b73abc8569991d6cc57a0c4e414699f3240acf6))
* SAML service provider sign-in and assertion consumer service (part b of [#329](https://github.com/tugrahq/tugra/issues/329)) ([#373](https://github.com/tugrahq/tugra/issues/373)) ([a9aef3e](https://github.com/tugrahq/tugra/commit/a9aef3e31728e7a2a4d449b9c6d59b3329d17363))
* SCIM 2.0 provisioning of users ([#350](https://github.com/tugrahq/tugra/issues/350)) ([6663911](https://github.com/tugrahq/tugra/commit/66639116f4a0837e97498f38d28a1e86f9e44da6))
* SCIM email verified by the source and User groups attribute ([#356](https://github.com/tugrahq/tugra/issues/356)) ([#378](https://github.com/tugrahq/tugra/issues/378)) ([869748f](https://github.com/tugrahq/tugra/commit/869748fe593ed3369ebc53e979dffd87e4cfec2b))
* SCIM groups mapped to roles ([#354](https://github.com/tugrahq/tugra/issues/354)) ([ac3f4b4](https://github.com/tugrahq/tugra/commit/ac3f4b40f490c615cf6ef31cbe1d26ac02ce6daf)), refs [#327](https://github.com/tugrahq/tugra/issues/327)
* self-service link and unlink of Google and Apple on the account page ([#353](https://github.com/tugrahq/tugra/issues/353)) ([db6b0f5](https://github.com/tugrahq/tugra/commit/db6b0f5a8560603659a92f428471c1a97e052b34))
* sign in with a passkey and passkey as a second factor (part b of [#331](https://github.com/tugrahq/tugra/issues/331)) ([#369](https://github.com/tugrahq/tugra/issues/369)) ([8a1aea5](https://github.com/tugrahq/tugra/commit/8a1aea51f70150d2f9a386f187dc158ea249eaa3))
* sign in with generic OpenID Connect providers ([#328](https://github.com/tugrahq/tugra/issues/328)) ([#365](https://github.com/tugrahq/tugra/issues/365)) ([db7688b](https://github.com/tugrahq/tugra/commit/db7688b5e83b721cff877416f3421704118a4998))
* sign in with LDAP or Active Directory bind ([#330](https://github.com/tugrahq/tugra/issues/330)) ([#370](https://github.com/tugrahq/tugra/issues/370)) ([39d4680](https://github.com/tugrahq/tugra/commit/39d46801bb319ce0cbacda12ea4bbc33f3c758f5))
* suspicious sign-in detection ([#332](https://github.com/tugrahq/tugra/issues/332)) ([#375](https://github.com/tugrahq/tugra/issues/375)) ([5adae58](https://github.com/tugrahq/tugra/commit/5adae58675dfa61c755ce51b4db24a29396702c7))
* verify phone numbers through a configurable message sender ([#359](https://github.com/tugrahq/tugra/issues/359)) ([e40ad76](https://github.com/tugrahq/tugra/commit/e40ad76dc0de939648784456019f18f14b0f6bc5)), refs [#333](https://github.com/tugrahq/tugra/issues/333)


### Bug Fixes

* **api:** answer 404 or 401 for a malformed tenant id instead of 500 ([#345](https://github.com/tugrahq/tugra/issues/345)) ([25e1da5](https://github.com/tugrahq/tugra/commit/25e1da58d5096dc4b84daeb8cc876e941e081756)), refs [#322](https://github.com/tugrahq/tugra/issues/322)
* **api:** Schemathesis failures of SAML clients, client grants and smtp ([#391](https://github.com/tugrahq/tugra/issues/391)) ([#392](https://github.com/tugrahq/tugra/issues/392)) ([af5ec38](https://github.com/tugrahq/tugra/commit/af5ec38b47512e22fd6a9ed692520c4e27b110e9))
* **api:** the document allows every provider key, tugra: role permissions and the emails of the server ([#390](https://github.com/tugrahq/tugra/issues/390)) ([d424db6](https://github.com/tugrahq/tugra/commit/d424db626c635c1e7a0848ab1b066c2f114fbf49))
* **api:** the document keeps the rules of an embedded request, grants of a client are optional, empty enum values, and the Schemathesis cases of SAML clients ([#391](https://github.com/tugrahq/tugra/issues/391)) ([af5ec38](https://github.com/tugrahq/tugra/commit/af5ec38b47512e22fd6a9ed692520c4e27b110e9))
* clean-up of an unverified account removes tokens and identities ([#384](https://github.com/tugrahq/tugra/issues/384)) ([#385](https://github.com/tugrahq/tugra/issues/385)) ([72d9750](https://github.com/tugrahq/tugra/commit/72d9750f8a2404ba457e003f9ea4d5478317f3d6))
* **deps:** update module github.com/beevik/etree to v1.8.1 ([#371](https://github.com/tugrahq/tugra/issues/371)) ([4185991](https://github.com/tugrahq/tugra/commit/4185991c01cadf5bdcba2a8a4d0a2166911a032e))
* **deps:** update module github.com/zitadel/oidc/v3 to v3.56.0 ([#318](https://github.com/tugrahq/tugra/issues/318)) ([0ac7bfb](https://github.com/tugrahq/tugra/commit/0ac7bfb28e5d3bec81cc5ff7b4c619508abfc265))
* email verification link keeps a password only for a person who shows it ([#388](https://github.com/tugrahq/tugra/issues/388)) ([93eac87](https://github.com/tugrahq/tugra/commit/93eac87e6c3acfabfdb5fa1edd3bd88c7d41ba72))
* keep the Authorization header out of the personal token audit event ([#364](https://github.com/tugrahq/tugra/issues/364)) ([a69b160](https://github.com/tugrahq/tugra/commit/a69b160fb9215ecfb480847a67fae8069a3b5457))
* name a personal token in the audit event by the stored id, not the header ([a69b160](https://github.com/tugrahq/tugra/commit/a69b160fb9215ecfb480847a67fae8069a3b5457))
* remove the duplicate personal access token migration ([#366](https://github.com/tugrahq/tugra/issues/366)) ([d9ff338](https://github.com/tugrahq/tugra/commit/d9ff33845995db4fe3187e5abaedce51fc1eca0c))
* remove the duplicate personal access token migration 00047 ([d9ff338](https://github.com/tugrahq/tugra/commit/d9ff33845995db4fe3187e5abaedce51fc1eca0c))
* renumber the personal access token migration to 00050 ([#363](https://github.com/tugrahq/tugra/issues/363)) ([cd6a12f](https://github.com/tugrahq/tugra/commit/cd6a12f80ff641112010e2ce1e7150ac2bdc32d5))

## [1.1.0](https://github.com/tugrahq/tugra/compare/v1.0.0...v1.1.0) (2026-12-23)


### Features

* add the management API and file keys for social sign-in providers ([#312](https://github.com/tugrahq/tugra/issues/312)) ([f86b2ca](https://github.com/tugrahq/tugra/commit/f86b2cab01202b860eac9d81a999b53b8fe4f265))
* add the provider layer for Google and Apple sign-in ([#311](https://github.com/tugrahq/tugra/issues/311)) ([399c013](https://github.com/tugrahq/tugra/commit/399c0136c8aecb368e9dcacad15c479ad22b556c))
* add the schema, provider store and linking rules for social sign-in ([#310](https://github.com/tugrahq/tugra/issues/310)) ([f929054](https://github.com/tugrahq/tugra/commit/f9290545f779b737c82bd5cc3a0071f970ef1a84))
* panel screens, guide and end-to-end tests for Google and Apple sign-in ([#314](https://github.com/tugrahq/tugra/issues/314)) ([62c0174](https://github.com/tugrahq/tugra/commit/62c017470123e3ccfebb3174cd8897c473045325))
* sign in with Google and Apple ([#313](https://github.com/tugrahq/tugra/issues/313)) ([9d321db](https://github.com/tugrahq/tugra/commit/9d321db4b32d8ad2903f379106c945194871fa92))


### Bug Fixes

* do not let a redirect to the sign-in page fail the release test ([#300](https://github.com/tugrahq/tugra/issues/300)) ([f5a8a8f](https://github.com/tugrahq/tugra/commit/f5a8a8ffe3f95a23a443b439a537c0612b134e70))
* harden Google and Apple sign-in after review ([#316](https://github.com/tugrahq/tugra/issues/316)) ([b74d988](https://github.com/tugrahq/tugra/commit/b74d98808c6a25b010023f687158d9001f1a847d))
* make the changed-ticket test really change the ticket ([#315](https://github.com/tugrahq/tugra/issues/315)) ([16ec930](https://github.com/tugrahq/tugra/commit/16ec93095ff8a26fd34ec57345cd3d6b344fa162))

## [1.0.0](https://github.com/tugrahq/tugra/compare/v0.14.0...v1.0.0) (2026-12-23)


### Features

* finish the design review of the mails, selects and empty states ([#291](https://github.com/tugrahq/tugra/issues/291)) ([7cfc434](https://github.com/tugrahq/tugra/commit/7cfc43404ce271888f06c1908036c5f95d7b4e85))


### Bug Fixes

* count only the advisory locks of the test database in the migrate lock test ([#298](https://github.com/tugrahq/tugra/issues/298)) ([0f7d7b0](https://github.com/tugrahq/tugra/commit/0f7d7b0e579e0514108062f5529b662e750141e5)), refs [#297](https://github.com/tugrahq/tugra/issues/297)
* report an unsupported key at its line in the file ([#296](https://github.com/tugrahq/tugra/issues/296)) ([9e275e4](https://github.com/tugrahq/tugra/commit/9e275e42d576d9da769417d3449f7b881133393b)), refs [#295](https://github.com/tugrahq/tugra/issues/295)

## [0.14.0](https://github.com/tugrahq/tugra/compare/v0.13.2...v0.14.0) (2026-12-23)


### Features

* redesign the panel and the built-in pages ([#287](https://github.com/tugrahq/tugra/issues/287)) ([0656846](https://github.com/tugrahq/tugra/commit/06568463fecd623aff1f3a698409a1d9367e5d7a)), refs [#200](https://github.com/tugrahq/tugra/issues/200)

## [0.13.2](https://github.com/tugrahq/tugra/compare/v0.13.1...v0.13.2) (2026-12-23)


### Bug Fixes

* make the migration lock safe behind PgBouncer in transaction mode ([#285](https://github.com/tugrahq/tugra/issues/285)) ([f9909f8](https://github.com/tugrahq/tugra/commit/f9909f8db014d86c451748e0913ddd3ac5bf4ec7))

## [0.13.1](https://github.com/tugrahq/tugra/compare/v0.13.0...v0.13.1) (2026-12-22)


### Bug Fixes

* repair the failures of the nightly run of 2026-12-22 ([#283](https://github.com/tugrahq/tugra/issues/283)) ([21c99ce](https://github.com/tugrahq/tugra/commit/21c99ce4581ee014a10e7c2ff2c84216570a1f6d))

## [0.13.0](https://github.com/tugrahq/tugra/compare/v0.12.3...v0.13.0) (2026-12-22)


### Features

* describe the value rules of requests in the OpenAPI document ([#279](https://github.com/tugrahq/tugra/issues/279)) ([9cdf8c5](https://github.com/tugrahq/tugra/commit/9cdf8c57f816290622e4f82f4675b84e63cfc27e)), refs [#261](https://github.com/tugrahq/tugra/issues/261)
* send Permissions-Policy and cross-origin policies ([#272](https://github.com/tugrahq/tugra/issues/272)) ([ec6023c](https://github.com/tugrahq/tugra/commit/ec6023ca10bb62ad40d3c49dd908a7294385f08a)), refs [#263](https://github.com/tugrahq/tugra/issues/263)


### Bug Fixes

* ask a second proof for the first second factor under the required policy ([#277](https://github.com/tugrahq/tugra/issues/277)) ([24f1cd4](https://github.com/tugrahq/tugra/commit/24f1cd456af65fab7666e165061a382c112ad304))
* bound the wait for a hash slot and reserve capacity for known accounts ([#273](https://github.com/tugrahq/tugra/issues/273)) ([df59abe](https://github.com/tugrahq/tugra/commit/df59abe2e8a7e5c91a2c44243025d59970c43725)), refs [#267](https://github.com/tugrahq/tugra/issues/267)
* cap audit writes for anonymous failures per address and realm ([#270](https://github.com/tugrahq/tugra/issues/270)) ([5e2863a](https://github.com/tugrahq/tugra/commit/5e2863a78aa46cce541bf513321045999d00a2a5))
* count wrong passwords per account and address, and lock an account for all addresses at ten times as many ([7b54b64](https://github.com/tugrahq/tugra/commit/7b54b64acd0636c057267c8b13215080d03bdf26)), refs [#267](https://github.com/tugrahq/tugra/issues/267)
* limit sign-in requests of the authorization endpoint and wrong client secrets of the direct API ([#276](https://github.com/tugrahq/tugra/issues/276)) ([651ed83](https://github.com/tugrahq/tugra/commit/651ed83a0da922ad7129efca78535520643f95e4)), refs [#267](https://github.com/tugrahq/tugra/issues/267)
* lock an account for all addresses only at ten times the attempts of one address ([#278](https://github.com/tugrahq/tugra/issues/278)) ([7b54b64](https://github.com/tugrahq/tugra/commit/7b54b64acd0636c057267c8b13215080d03bdf26))
* make the TOTP tests independent of the 30 second step ([#274](https://github.com/tugrahq/tugra/issues/274)) ([9e45ed2](https://github.com/tugrahq/tugra/commit/9e45ed2e7ca1abd687a9de2ccdba4d45f9ed1e8c))
* serve a flood in order and wait for the new user in the quick start ([#268](https://github.com/tugrahq/tugra/issues/268)) ([cb1e2c9](https://github.com/tugrahq/tugra/commit/cb1e2c94bd5306dfb60b24707500a6a58f1ec022))
* small hardening from the second internal review ([#269](https://github.com/tugrahq/tugra/issues/269)) ([525028e](https://github.com/tugrahq/tugra/commit/525028e62bc967061c55f9435337a4200c83dd8b))

## [0.12.3](https://github.com/tugrahq/tugra/compare/v0.12.2...v0.12.3) (2026-12-22)


### Bug Fixes

* answer 400 or 404 instead of 500 for NUL bytes, and JSON for unknown API paths ([#250](https://github.com/tugrahq/tugra/issues/250)) ([6ad7024](https://github.com/tugrahq/tugra/commit/6ad7024a87e26a3285211df4d1ebbc33513d344e))
* count lines like YAML in the FuzzParse line assertion ([#259](https://github.com/tugrahq/tugra/issues/259)) ([7583c10](https://github.com/tugrahq/tugra/commit/7583c10b8d929ab1c62f17f4821493d9b94e7460))
* do not cut TestRunFails address in use at 2 s ([#235](https://github.com/tugrahq/tugra/issues/235)) ([33eb6f8](https://github.com/tugrahq/tugra/commit/33eb6f86420aab53eba9d025fbcb9e7c3e39e37f))
* give /readyz a database connection of its own ([#251](https://github.com/tugrahq/tugra/issues/251)) ([6742829](https://github.com/tugrahq/tugra/commit/67428291120ae8a944bbe2af7ccfc6158d866d0d))
* log in to the registry for cosign when signing the chart ([#247](https://github.com/tugrahq/tugra/issues/247)) ([c4485bc](https://github.com/tugrahq/tugra/commit/c4485bc8830a6441b7b00592167d04102df4f863))
* **panel:** keep the chosen tenant when moving between screens ([#256](https://github.com/tugrahq/tugra/issues/256)) ([6d08053](https://github.com/tugrahq/tugra/commit/6d08053ea0abb5d611deb163a2da72954dac4bee))
* **test:** do not cut TestRunFails address in use at 2 s ([33eb6f8](https://github.com/tugrahq/tugra/commit/33eb6f86420aab53eba9d025fbcb9e7c3e39e37f))

## [0.12.2](https://github.com/tugrahq/tugra/compare/v0.12.1...v0.12.2) (2026-12-22)


### Bug Fixes

* end requests that wait for a stalled database, add failure, load and soak tests ([#242](https://github.com/tugrahq/tugra/issues/242)) ([17273b8](https://github.com/tugrahq/tugra/commit/17273b8798e7a905941797051e233223641d5589)), refs [#225](https://github.com/tugrahq/tugra/issues/225)

## [0.12.1](https://github.com/tugrahq/tugra/compare/v0.12.0...v0.12.1) (2026-12-22)


### Bug Fixes

* bound password hash concurrency and set the Go memory limit from the container ([#237](https://github.com/tugrahq/tugra/issues/237)) ([b6f52a1](https://github.com/tugrahq/tugra/commit/b6f52a1a9196469cf58399aef53c4fc5f74881a4)), refs [#234](https://github.com/tugrahq/tugra/issues/234)
* point the Argo CD install example at the current chart version ([#236](https://github.com/tugrahq/tugra/issues/236)) ([003358c](https://github.com/tugrahq/tugra/commit/003358c76425699c5164894116100eeeafca91cb))

## [0.12.0](https://github.com/tugrahq/tugra/compare/v0.11.0...v0.12.0) (2026-12-22)


### Features

* built-in account page for password, sessions and second factor ([#217](https://github.com/tugrahq/tugra/issues/217)) ([867843d](https://github.com/tugrahq/tugra/commit/867843d896faa6ec5204cc04a76d8b9cae093b1a))
* email notices for security-relevant account changes ([#212](https://github.com/tugrahq/tugra/issues/212)) ([01198db](https://github.com/tugrahq/tugra/commit/01198db9d02b29e30f3b5dcb0910dfd7c8b4a4b5))
* **panel:** audit log viewer screen ([#211](https://github.com/tugrahq/tugra/issues/211)) ([2bf245b](https://github.com/tugrahq/tugra/commit/2bf245ba85501b24a95b10685ec24b8638722a32))
* **panel:** screens for tenants, settings and SMTP ([#209](https://github.com/tugrahq/tugra/issues/209)) ([addb492](https://github.com/tugrahq/tugra/commit/addb492b550b6ce5b8b8a7d46384685c2a5abb6c))
* **panel:** security notices and account page on the settings screen ([#219](https://github.com/tugrahq/tugra/issues/219)) ([cafbc30](https://github.com/tugrahq/tugra/commit/cafbc30b410c9f5693fb46ee085573ea851b65ac))
* tugra config check and tugra version ([#216](https://github.com/tugrahq/tugra/issues/216)) ([db9e987](https://github.com/tugrahq/tugra/commit/db9e9870f9320d8a23e9a78ad7a197fe70960c0d))


### Bug Fixes

* **ci:** publish the compose test proxy on a free loopback port ([#221](https://github.com/tugrahq/tugra/issues/221)) ([aabc0e6](https://github.com/tugrahq/tugra/commit/aabc0e6c19d32efc836a2f0b08f66808a3b27aa7))


### Performance Improvements

* benchmark, footprint numbers and sizing guide ([#229](https://github.com/tugrahq/tugra/issues/229)) ([741171d](https://github.com/tugrahq/tugra/commit/741171db2fa5c5bf8f0395fdd64195a74d43ad4c)), refs [#196](https://github.com/tugrahq/tugra/issues/196)

## [0.11.0](https://github.com/tugrahq/tugra/compare/v0.10.0...v0.11.0) (2026-12-22)


### Features

* **panel:** admin panel in the binary and its build ([#185](https://github.com/tugrahq/tugra/issues/185)) ([dcb9611](https://github.com/tugrahq/tugra/commit/dcb9611c1cbad71fe617eaeccb65f3ed94cf1516))
* **panel:** screens for roles, permissions and clients ([#205](https://github.com/tugrahq/tugra/issues/205)) ([08dbbc0](https://github.com/tugrahq/tugra/commit/08dbbc0d3e2b91a63a3df7d1d9f30e1fba29e818))
* **panel:** screens for users, sessions and invitations ([#203](https://github.com/tugrahq/tugra/issues/203)) ([a7fb6c6](https://github.com/tugrahq/tugra/commit/a7fb6c6996321a9ada89786369f5eeb33c0c9bab))
* **panel:** sign-in and session for the admin panel ([#202](https://github.com/tugrahq/tugra/issues/202)) ([724ce2a](https://github.com/tugrahq/tugra/commit/724ce2a25b00e178a0a287e530bb59c97ca25c5c)), refs [#163](https://github.com/tugrahq/tugra/issues/163)
* **panel:** the admin panel in the binary and its build ([dcb9611](https://github.com/tugrahq/tugra/commit/dcb9611c1cbad71fe617eaeccb65f3ed94cf1516))


### Bug Fixes

* clean the tenant value in the remaining log calls ([#204](https://github.com/tugrahq/tugra/issues/204)) ([5f25968](https://github.com/tugrahq/tugra/commit/5f259680241bd05b090cca5de45cca167b12bae0))
* make the counter-clearing log test deterministic ([#208](https://github.com/tugrahq/tugra/issues/208)) ([df859d5](https://github.com/tugrahq/tugra/commit/df859d52f1f396a85652a17255ada5440175c0bb))

## [0.10.0](https://github.com/tugrahq/tugra/compare/v0.9.0...v0.10.0) (2026-12-22)


### Features

* Helm chart ([#181](https://github.com/tugrahq/tugra/issues/181)) ([1c9f7ab](https://github.com/tugrahq/tugra/commit/1c9f7ab2266d9d5deca6e8fdf4d8c25375eb1817))
* publish the Helm chart with releases ([#183](https://github.com/tugrahq/tugra/issues/183)) ([f081f36](https://github.com/tugrahq/tugra/commit/f081f36935e5a1fe1126177071f927b04d96e25d))


### Bug Fixes

* keep the Chart.yaml format when release-please bumps it ([#184](https://github.com/tugrahq/tugra/issues/184)) ([4eb4c93](https://github.com/tugrahq/tugra/commit/4eb4c93661568aae81146027982c8f5c0e40e6c5))

## [0.9.0](https://github.com/tugrahq/tugra/compare/v0.8.0...v0.9.0) (2026-12-22)


### Features

* audit event retention ([#179](https://github.com/tugrahq/tugra/issues/179)) ([b27c8d7](https://github.com/tugrahq/tugra/commit/b27c8d77197ee0451a92fb369c137a780ce25c44))

## [0.8.0](https://github.com/tugrahq/tugra/compare/v0.7.4...v0.8.0) (2026-12-22)


### Features

* caller, user search and configuration flag in the management API ([#157](https://github.com/tugrahq/tugra/issues/157)) ([3e1d0dd](https://github.com/tugrahq/tugra/commit/3e1d0dd56d064b653b77f290478813c65a59063f))
* caller, user search and configuration flag in the management API ([#177](https://github.com/tugrahq/tugra/issues/177)) ([3e1d0dd](https://github.com/tugrahq/tugra/commit/3e1d0dd56d064b653b77f290478813c65a59063f))
* MFA policy per tenant and system realm ([#176](https://github.com/tugrahq/tugra/issues/176)) ([908964a](https://github.com/tugrahq/tugra/commit/908964a3a100ab264f8d2ff0e79f9f11e92de8c9))
* read the audit log through the management API ([#158](https://github.com/tugrahq/tugra/issues/158)) ([6206c66](https://github.com/tugrahq/tugra/commit/6206c664b1a5b7ba775d8abf49ba2fe0490973af))
* read the audit log through the management API ([#178](https://github.com/tugrahq/tugra/issues/178)) ([6206c66](https://github.com/tugrahq/tugra/commit/6206c664b1a5b7ba775d8abf49ba2fe0490973af))
* reset MFA through the API and the command line ([#173](https://github.com/tugrahq/tugra/issues/173)) ([07011c9](https://github.com/tugrahq/tugra/commit/07011c9464a6a8827c011c852f38da162bc5bbeb))
* second factor in the browser flow ([#175](https://github.com/tugrahq/tugra/issues/175)) ([174502f](https://github.com/tugrahq/tugra/commit/174502f0fd6049bd02fbd8cc5f36b9d2d521cbce))
* second factor in the direct API ([#174](https://github.com/tugrahq/tugra/issues/174)) ([ef88f9c](https://github.com/tugrahq/tugra/commit/ef88f9c932b477ec97327c07bbc5e2b88ddc4d18))
* TOTP factors, storage and checking ([#171](https://github.com/tugrahq/tugra/issues/171)) ([15bdae9](https://github.com/tugrahq/tugra/commit/15bdae9e717717d4cdd73161930e85798ffb52b1))

## [0.7.4](https://github.com/tugrahq/tugra/compare/v0.7.3...v0.7.4) (2026-12-21)


### Bug Fixes

* add limits to email delivery ([#150](https://github.com/tugrahq/tugra/issues/150)) ([7e165a4](https://github.com/tugrahq/tugra/commit/7e165a41136d35dd19a49a329639ce7682932d20))
* bound metric labels, keep audit events and check id_token_hint after sign-in ([#148](https://github.com/tugrahq/tugra/issues/148)) ([264e9d9](https://github.com/tugrahq/tugra/commit/264e9d91880b9a9c8ebd52ea6a1f3952c5f0a512))
* limit SMTP replies and the concurrent mail of one tenant ([7e165a4](https://github.com/tugrahq/tugra/commit/7e165a41136d35dd19a49a329639ce7682932d20))
* only a system administrator can change a login_client ([#146](https://github.com/tugrahq/tugra/issues/146)) ([de2410f](https://github.com/tugrahq/tugra/commit/de2410f9b6c370bb9629c1c8ad6507fbd6cc3fa6))
* tighten how rate limits count attempts ([#149](https://github.com/tugrahq/tugra/issues/149)) ([b1e0813](https://github.com/tugrahq/tugra/commit/b1e0813dae0423c2f64f07768108f6b02fb87693))

## [0.7.3](https://github.com/tugrahq/tugra/compare/v0.7.2...v0.7.3) (2026-12-21)


### Bug Fixes

* ignore acr_values and claims in authorization requests ([#144](https://github.com/tugrahq/tugra/issues/144)) ([b187c46](https://github.com/tugrahq/tugra/commit/b187c46b9a44997d4a0184139f926a470cad0f69))

## [0.7.2](https://github.com/tugrahq/tugra/compare/v0.7.1...v0.7.2) (2026-12-21)


### Bug Fixes

* **oauth:** issue a new ID token on refresh ([#139](https://github.com/tugrahq/tugra/issues/139)) ([ea8e2e0](https://github.com/tugrahq/tugra/commit/ea8e2e00a8f52b36fa97216fd1a6dbbb76ce4b79))

## [0.7.1](https://github.com/tugrahq/tugra/compare/v0.7.0...v0.7.1) (2026-12-21)


### Bug Fixes

* end the session when a code is reused during its first redemption ([#137](https://github.com/tugrahq/tugra/issues/137)) ([1780167](https://github.com/tugrahq/tugra/commit/1780167e7fd10a83c6a43533946d6cf7199dcd12))
* **oauth:** accept prompt=consent and the granted scope on refresh, run the conformance suite ([#135](https://github.com/tugrahq/tugra/issues/135)) ([5954ffa](https://github.com/tugrahq/tugra/commit/5954ffa5efc5924f8092bd23acedff4b1eb74126)), refs [#86](https://github.com/tugrahq/tugra/issues/86)

## [0.7.0](https://github.com/tugrahq/tugra/compare/v0.6.0...v0.7.0) (2026-12-21)


### Features

* add email verification ([#132](https://github.com/tugrahq/tugra/issues/132)) ([4e32679](https://github.com/tugrahq/tugra/commit/4e3267946d42a2a8211d65f7030cd2afff195d94))
* add invitations ([#134](https://github.com/tugrahq/tugra/issues/134)) ([ee443a1](https://github.com/tugrahq/tugra/commit/ee443a14f56f02a81d6ebdd4a60203cf3a86bb6c)), refs [#90](https://github.com/tugrahq/tugra/issues/90)
* add password reset by email ([#133](https://github.com/tugrahq/tugra/issues/133)) ([e4b2d11](https://github.com/tugrahq/tugra/commit/e4b2d11680b491135408b1532f7f532e6e8ad4d2))
* add the email queue and message templates ([#130](https://github.com/tugrahq/tugra/issues/130)) ([3d83575](https://github.com/tugrahq/tugra/commit/3d835752b5ba7f4e5572b57caa8cad3ee23a55a0))

## [0.6.0](https://github.com/tugrahq/tugra/compare/v0.5.1...v0.6.0) (2026-12-21)


### Features

* add SMTP settings, their API and configuration ([#128](https://github.com/tugrahq/tugra/issues/128)) ([32178e6](https://github.com/tugrahq/tugra/commit/32178e6567fd7732f758a0fce33d6f97ec7e688f))

## [0.5.1](https://github.com/tugrahq/tugra/compare/v0.5.0...v0.5.1) (2026-12-21)


### Bug Fixes

* keep offline_access sessions when the same user signs in again ([#126](https://github.com/tugrahq/tugra/issues/126)) ([a1f1f33](https://github.com/tugrahq/tugra/commit/a1f1f33835f89e17d770946dde4e2116d77847e6))

## [0.5.0](https://github.com/tugrahq/tugra/compare/v0.4.0...v0.5.0) (2026-12-21)


### Features

* rotate the encryption key with more than one key ([#124](https://github.com/tugrahq/tugra/issues/124)) ([5eebd46](https://github.com/tugrahq/tugra/commit/5eebd466b628af5c4c77a9c5da51e1fa98d89eb8))

## [0.4.0](https://github.com/tugrahq/tugra/compare/v0.3.0...v0.4.0) (2026-12-21)


### Features

* add tenant branding to the built-in pages ([#119](https://github.com/tugrahq/tugra/issues/119)) ([2ce35c2](https://github.com/tugrahq/tugra/commit/2ce35c25678e6af90ad008d502e95070196dbdf7))
* add the custom login URL with a login challenge ([#122](https://github.com/tugrahq/tugra/issues/122)) ([283d620](https://github.com/tugrahq/tugra/commit/283d6204cd153cfa946a72749ed19dce45490e16)), refs [#85](https://github.com/tugrahq/tugra/issues/85)


### Bug Fixes

* let offline_access sessions outlive the single sign-on session ([#121](https://github.com/tugrahq/tugra/issues/121)) ([4a5deba](https://github.com/tugrahq/tugra/commit/4a5deba2957c117b4a95815aa8f4243876116e67))

## [0.3.0](https://github.com/tugrahq/tugra/compare/v0.2.0...v0.3.0) (2026-12-21)


### Features

* **api:** add the management API for user sessions ([#116](https://github.com/tugrahq/tugra/issues/116)) ([468d579](https://github.com/tugrahq/tugra/commit/468d579aa57b8c045c642abaa3a3c20df677ced8))
* **api:** list and end the sessions of a user ([468d579](https://github.com/tugrahq/tugra/commit/468d579aa57b8c045c642abaa3a3c20df677ced8))

## [0.2.0](https://github.com/tugrahq/tugra/compare/v0.1.1...v0.2.0) (2026-12-19)


### Features

* **clientip:** add trusted proxies and the client IP of browser requests ([#105](https://github.com/tugrahq/tugra/issues/105)) ([a61f5d9](https://github.com/tugrahq/tugra/commit/a61f5d9a1c0f407e56dce06986eeed8079cb506b))
* **clients:** add settings for OpenID Connect ([#103](https://github.com/tugrahq/tugra/issues/103)) ([fd6469d](https://github.com/tugrahq/tugra/commit/fd6469dd2ecb8f9076ce9d06d0a7b756c99eb7f2))
* **login:** add the built-in sign-in page ([#106](https://github.com/tugrahq/tugra/issues/106)) ([321b085](https://github.com/tugrahq/tugra/commit/321b085c0f38a7bb99254e319493158be4c54b46))
* **oauth:** add the authorization_code grant with PKCE at the token endpoint ([#108](https://github.com/tugrahq/tugra/issues/108)) ([9bc9331](https://github.com/tugrahq/tugra/commit/9bc933107d09b2ccbdf3512c198bc71687136a6d))
* **oauth:** add the authorize endpoint and authorization codes ([#107](https://github.com/tugrahq/tugra/issues/107)) ([410910b](https://github.com/tugrahq/tugra/commit/410910b033661938f26bcf1d315feb899cea660d))
* **oauth:** add the token revocation endpoint ([#112](https://github.com/tugrahq/tugra/issues/112)) ([e2d753d](https://github.com/tugrahq/tugra/commit/e2d753d0564eb32c98ff1b1b9a25539bec5f8ff0))
* **oidc:** add RP-initiated logout ([#111](https://github.com/tugrahq/tugra/issues/111)) ([d62857a](https://github.com/tugrahq/tugra/commit/d62857a17cd2036a9ea93e83053f9ff71de0078f))
* **oidc:** add RP-initiated logout with the end session endpoint ([#95](https://github.com/tugrahq/tugra/issues/95)) ([d62857a](https://github.com/tugrahq/tugra/commit/d62857a17cd2036a9ea93e83053f9ff71de0078f))
* **oidc:** add the ID token, UserInfo and discovery of the code flow ([#110](https://github.com/tugrahq/tugra/issues/110)) ([0acb860](https://github.com/tugrahq/tugra/commit/0acb8608b433543c6b71115964fbbd95437ef306))
* **onetime:** add one-time tokens and a rate limiter with purposes ([#101](https://github.com/tugrahq/tugra/issues/101)) ([e35a0ec](https://github.com/tugrahq/tugra/commit/e35a0ecfd19ffa87f4ea7402e380701ddd9cf6d2))
* **settings:** add the tenant setting token_metadata_claims ([#109](https://github.com/tugrahq/tugra/issues/109)) ([7067c72](https://github.com/tugrahq/tugra/commit/7067c724e4828f08537939a0577ab7eebc83cc23))
* **sso:** add single sign-on session model and cookie ([#104](https://github.com/tugrahq/tugra/issues/104)) ([3d7a7e2](https://github.com/tugrahq/tugra/commit/3d7a7e2c467598596e46decc687c777b024e234f))
* **sso:** add single sign-on sessions and cookie ([3d7a7e2](https://github.com/tugrahq/tugra/commit/3d7a7e2c467598596e46decc687c777b024e234f))


### Bug Fixes

* build the logout redirect from the registered address and write U+FFFD as an escape ([#113](https://github.com/tugrahq/tugra/issues/113)) ([f9d35b8](https://github.com/tugrahq/tugra/commit/f9d35b878c891c529440ac782d0b7b123ed01c2a))
* **deps:** update module golang.org/x/crypto to v0.62.0 ([#115](https://github.com/tugrahq/tugra/issues/115)) ([c997294](https://github.com/tugrahq/tugra/commit/c9972940e00da3587cb759f21645584e57b7b17d))
* **oauth:** put the registered address first in the logout Location ([#114](https://github.com/tugrahq/tugra/issues/114)) ([fb1db26](https://github.com/tugrahq/tugra/commit/fb1db269fd11117f9a7f8eb978accdcf4da13b3d))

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
