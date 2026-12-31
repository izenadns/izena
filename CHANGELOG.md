# Changelog

## [0.2.0](https://github.com/izenadns/izena/compare/v0.1.0...v0.2.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* enforce scoped grants and coordinate openfga bootstrap
* unify database configuration and preserve connection ownership
* discover zone replicas and fail over shared storage endpoints
* enforce provider request budgets and conditional dns writes

### Features

* add configurable audit retention ([3af8a38](https://github.com/izenadns/izena/commit/3af8a386ffab0a0889c0fcd4f5c6e902d5dbfd2b))
* coalesce zone reads and share short-lived results across replicas ([9889992](https://github.com/izenadns/izena/commit/98899924292e876c8159784e8fa09409154f3f0c))
* coordinate dns operations and shared reports across replicas ([a8c3468](https://github.com/izenadns/izena/commit/a8c3468f995f105b53801fb60354b4d744e0cee7))
* discover zone replicas and fail over shared storage endpoints ([d445daa](https://github.com/izenadns/izena/commit/d445daa494fb3552e56eae13a6e1d2ea3d1889bc))
* enforce provider request budgets and conditional dns writes ([47a3317](https://github.com/izenadns/izena/commit/47a3317a87430bbdb2a03b18329717529654c573))
* instrument the application and provide development telemetry ([f51eeab](https://github.com/izenadns/izena/commit/f51eeab54300963c7bcdbe4bdcbe91ed98854d37))
* publish a platform census and scope dashboard and audit access ([4563926](https://github.com/izenadns/izena/commit/4563926b80dee12872a8bfda112ca906eedd5d3f))


### Bug Fixes

* bound authentication work and coordinate browser sessions ([2caefec](https://github.com/izenadns/izena/commit/2caefece090a1570f9a24ad31f59f82f8dfdba83))
* enforce scoped grants and coordinate openfga bootstrap ([5cae396](https://github.com/izenadns/izena/commit/5cae396789f8351345d05d89ae5108dd6be50e77))
* unify database configuration and preserve connection ownership ([fbfd93f](https://github.com/izenadns/izena/commit/fbfd93f48526856492454c66593a9eeb7c5563e3))


### Performance

* reduce provider requests for dns census and zone reads ([dfdda22](https://github.com/izenadns/izena/commit/dfdda22b65d901cb0cf9f76a8deee7f10f3cfbc8))


### Refactoring

* simplify browser workflows and shared controls ([1f5c253](https://github.com/izenadns/izena/commit/1f5c2533553a692732d3fa8c54ffb14912f0b155))


### Tests

* isolate development databases and simplify integration fixtures ([7eb58eb](https://github.com/izenadns/izena/commit/7eb58eb9e3ffdf3fde092bedba2543e78d4a17ac))


### Build

* update application and development dependencies ([98aeda7](https://github.com/izenadns/izena/commit/98aeda7f56e88cd5557c0fea937bbc6277fc11eb))
* update go and refresh dependency locks ([d3a2693](https://github.com/izenadns/izena/commit/d3a26932978ac2aff196754d5b3ed1e82e4d49d2))


### CI

* verify release tags and avoid duplicate binary artifacts ([e5234af](https://github.com/izenadns/izena/commit/e5234af06c0a4288c8ab5a5358904212853db175))

## 0.1.0 (2026-12-06)


### Features

* add browser authentication workflows ([7c6203b](https://github.com/izenadns/izena/commit/7c6203b1874178ecc57d56fa42848a6fa7e315cd))
* add environment and access administration ([6fc141b](https://github.com/izenadns/izena/commit/6fc141b69424db6964edad9089b4b38a0981030e))
* add environment navigation and overview ([70dc6be](https://github.com/izenadns/izena/commit/70dc6be9cd68c1ee5ac928e22c95a6c03c072080))
* add optional development demo data ([6676c5f](https://github.com/izenadns/izena/commit/6676c5f70726710f9c8bbfa915ceb4e295db6792))
* add secret and identity primitives ([2bbba86](https://github.com/izenadns/izena/commit/2bbba86a1ddfbb6fdec8a10dcee30187c91cd4fb))
* add server and dns workbenches ([b1dbcc4](https://github.com/izenadns/izena/commit/b1dbcc4957e2f010d5a9dc55562d9a8d15cc5fc6))
* add sqlite support and move persistence to bun ([3b14e32](https://github.com/izenadns/izena/commit/3b14e3227b920ce078810c5fb59b7b3fcc51ddb5))
* add the powerdns transport adapter ([e266b4f](https://github.com/izenadns/izena/commit/e266b4ff4a87d2a9888caca4fe7baacafd5a94f2))
* administer authoritative dns data ([d7d1355](https://github.com/izenadns/izena/commit/d7d1355c120f094b2b7b42f5c62359373832cd56))
* administer global identities ([b929183](https://github.com/izenadns/izena/commit/b92918315f363eac6f9708972ea5907d647a3365))
* administer identities credentials and access ([6063601](https://github.com/izenadns/izena/commit/6063601cd0f142dbb1c2bbf20e33f516d5c07ccc))
* administer powerdns server connections ([379158f](https://github.com/izenadns/izena/commit/379158f8aed231e743e0883acee6a22383e24093))
* audit and instrument application lifecycle ([5433704](https://github.com/izenadns/izena/commit/5433704b0c0a40a4f8bc257f2c11ebea6bb9d5c5))
* browse audit history ([d50188f](https://github.com/izenadns/izena/commit/d50188f7c0b6abeee070da573ec36e0984b78680))
* compose the public application ([c3ab9ce](https://github.com/izenadns/izena/commit/c3ab9cefe438a3628ab84ae7aca3097fa32ad43e))
* configure application runtime ([cf0f8be](https://github.com/izenadns/izena/commit/cf0f8be75774130fc9c5c1803e28e6b810d90a60))
* define the public administration contract ([da6c579](https://github.com/izenadns/izena/commit/da6c579c54dacfeb1edfd52a3b8c602f61da40f4))
* delete users and revoke their access ([8bf9079](https://github.com/izenadns/izena/commit/8bf9079f46a61a7b87792e078bed37bcd7f988bf))
* embed authorization and permission ceilings ([fc05760](https://github.com/izenadns/izena/commit/fc05760bba0089be43ea087a09b665e9ebe56cf8))
* embed dex identity and browser flows ([cbd967c](https://github.com/izenadns/izena/commit/cbd967cdf81b0f5d470145d7b74bb961d2da45ad))
* enforce public http security boundaries ([175bdd8](https://github.com/izenadns/izena/commit/175bdd8f3fc231151ac8b68b9e83a8898c92a4e5))
* establish application persistence ([ed43a58](https://github.com/izenadns/izena/commit/ed43a5808ff2f69e8d1b477f9d67f5709668f1d0))
* establish shared browser infrastructure ([c467f4a](https://github.com/izenadns/izena/commit/c467f4a2860f81488a51a371441f2b9d00c4ed33))
* manage machine and personal credentials ([9eea84d](https://github.com/izenadns/izena/commit/9eea84da3f83a307e132814c18ae64962c7e15a0))
* map ldap and oidc groups to izena access ([2e7212e](https://github.com/izenadns/izena/commit/2e7212e76dd3f8cee7ce0f05aa92fd7b59ecad8b))
* run dns providers as embedded wasm connectors ([4928f5f](https://github.com/izenadns/izena/commit/4928f5f2fe5059ed21f74369091e40df8a67b7c7))
* secure browser session lifecycles ([574180f](https://github.com/izenadns/izena/commit/574180f58aadc81d8ecd2943bf800f59b19c4b06))
* serve the embedded browser client ([0e25ef2](https://github.com/izenadns/izena/commit/0e25ef2a3cb7d728ddd0d157875757bf9903b9cf))


### Refactoring

* simplify embedded dex and openfga integration ([c617594](https://github.com/izenadns/izena/commit/c6175947a8d50f31e2421b6adef41e5394768580))


### Documentation

* document deployment and release workflows ([325f3f8](https://github.com/izenadns/izena/commit/325f3f8a03caa2ce657a1305cfcb3a855fdc2ec1))


### Tests

* cover application behavior ([1f69b3a](https://github.com/izenadns/izena/commit/1f69b3a284160af5393fbbe4e2166c10a5c8d709))


### Build

* establish locked toolchains and commands ([b3cefaf](https://github.com/izenadns/izena/commit/b3cefaf959c95633e517a1f8d146573ec2a7ba49))
* package and release the embedded application ([de2c2bc](https://github.com/izenadns/izena/commit/de2c2bcebba8aa7e576104f7328c14f0f580c8dd))
* prepare the initial 0.1 release ([1968648](https://github.com/izenadns/izena/commit/19686486d046c4e16da55b16fa89fe11da9c0e19))


### Maintenance

* establish repository policy ([4a1e55f](https://github.com/izenadns/izena/commit/4a1e55f1a1ea9e444f0a81a1c16b1f0898143d1c))

## Changelog
