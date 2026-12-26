Test fixtures for lessence integration tests.

- `nginx_sample.log` — from [elastic/examples](https://github.com/elastic/examples) (Apache-2.0)
- `microservices.log` — synthetic, hand-written
- `kubelet_2k.log` — a kubelet log of a test cluster, rewritten with
  `lessence --anonymize --anonymize-words FILE`: node, pod, volume and
  container names, ids, hashes and addresses are made up; names of public
  software are not
- `fold_regressions.log` — short blocks made for one rule each; the
  addresses and host names in them are made up
