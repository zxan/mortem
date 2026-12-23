package symbol

import "testing"

func TestDemangle(t *testing.T) {
	for in, want := range map[string]string{
		"string_at.lto_priv.0":                         "string_at",
		"_PyEval_EvalFrameDefault.cold":                "_PyEval_EvalFrameDefault",
		"_PyObject_MakeTpCall.constprop.0":             "_PyObject_MakeTpCall",
		"foo.isra.0.part.3":                            "foo",
		"main":                                         "main",
		"version.2":                                    "version.2", // not a clone suffix
		"_ZNSt6vectorIiSaIiEE9push_backERKi":           "std::vector<int, std::allocator<int> >::push_back",
		"_ZN9__gnu_cxx27__verbose_terminate_handlerEv": "__gnu_cxx::__verbose_terminate_handler",
	} {
		if got := Demangle(in); got != want {
			t.Errorf("Demangle(%q) = %q, want %q", in, got, want)
		}
	}
}
