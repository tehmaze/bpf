// Package ociimage fetches files out of public OCI images for tests.
//
// It speaks just enough of the registry protocol to resolve an image index
// pinned by digest to the manifest of one platform, and to stream that
// image's layers, verifying the sha256 of the manifests and of every blob.
// Access is anonymous: when a registry answers 401 with a bearer challenge,
// a pull token is fetched from the advertised realm.
//
// Layers are applied in order and only files that satisfy a caller's
// predicate are handed to the caller; whiteout entries are not interpreted.
package ociimage
