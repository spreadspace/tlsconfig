package tlsconfig

import (
	"reflect"
	"testing"
)

func TestTLSConfigStructTags(t *testing.T) {
	typ := reflect.TypeOf(TLSConfig{})
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		var name string
		for _, format := range []string{"json", "yaml", "toml"} {
			value, ok := field.Tag.Lookup(format)
			if !ok || value == "" {
				t.Errorf("field %s: %s tag is missing or malformed: `%s`", field.Name, format, field.Tag)
				continue
			}
			if name == "" {
				name = value
			} else if value != name {
				t.Errorf("field %s: %s tag is '%s', but another tag uses '%s'", field.Name, format, value, name)
			}
		}
	}
}
