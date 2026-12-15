# SPO test profiles

`baseprofile-runc.yaml`, `baseprofile-crun.yaml` and `seccompprofile.yaml` are
copied unchanged from the `examples` directory of
sigs.k8s.io/security-profiles-operator at v1.1.3 (Apache License 2.0,
Copyright The Kubernetes Authors). The other YAML files are written for this
package.

The `*.oci.json` files are the profile the operator installs on the node:
its own code (`json.Marshal` of the merged `spec`, with the base profiles
unioned by sigs.k8s.io/security-profiles-merger) run by `oracle/gen.sh`.
See `oracle/` for the generator module.
