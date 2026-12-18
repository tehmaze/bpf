// Package testenv helps tests find their data files, and tells a checkout from a module download.
//
// The test data of this module lives in nested modules (directories with a
// go.mod file), so the Go tool leaves it out of the module zip. A test that
// needs a data file asks [Data] for it, and a package whose tests read data
// calls [Main] from its TestMain. In a checkout a missing file is a
// failure. In a module download the data was never there, so the test skips.
package testenv
