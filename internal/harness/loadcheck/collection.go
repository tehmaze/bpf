package loadcheck

// Collection is the kernel side of an [object.Collection]: its maps, created
// once, and the programs that [LoadCollection] loaded against them. Close it
// to release them.
type Collection struct {
	// Programs are the programs that the kernel loaded, by name. A program
	// that it rejected is absent; its Result says why.
	Programs map[string]*Program

	// Results are the outcomes of the programs asked for, by name.
	Results map[string]Result

	// Maps are the file descriptors of the maps, by name. A map that was not
	// created (it has an error in the object, or is a jump table) is absent.
	Maps map[string]int

	mapFDs []int // by index in the object's Maps, -1 for none
	btfFD  int
}
