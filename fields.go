package fortify

import (
	"database/sql"
	"fmt"
	"reflect"
	"time"
)

// fields reads the fields of a user that Fortify needs, by name, as package
// auth does.
type fields struct {
	v reflect.Value
}

func fieldsOf[U any](user *U) fields {
	return fields{reflect.ValueOf(user).Elem()}
}

// field returns the user's field called name. Register checked that the
// fields the enabled features need exist, so a missing one is a mistake in
// the program.
func (f fields) field(name string) reflect.Value {
	field := f.v.FieldByName(name)
	if !field.IsValid() {
		panic(fmt.Sprintf("fortify: %s has no %s field", f.v.Type(), name))
	}

	return field
}

// id returns the user's ID as text, as package auth keeps it.
func (f fields) id() string {
	return fmt.Sprint(f.field("ID").Interface())
}

// text returns a string, *string, or sql.NullString field's value, and
// whether it holds one (a nil pointer or an invalid NullString holds none).
func (f fields) text(name string) (string, bool) {
	field := f.field(name)
	switch value := field.Interface().(type) {
	case string:
		return value, value != ""
	case *string:
		if value == nil {
			return "", false
		}

		return *value, true
	case sql.NullString:
		return value.String, value.Valid
	}

	panic(fmt.Sprintf("fortify: %s.%s is a %s, but it must be a *string", f.v.Type(), name, field.Type()))
}

// set reports whether a time field holds a time: a *time.Time,
// time.Time, or sql.NullTime.
func (f fields) set(name string) bool {
	field := f.field(name)
	switch value := field.Interface().(type) {
	case *time.Time:
		return value != nil && !value.IsZero()
	case time.Time:
		return !value.IsZero()
	case sql.NullTime:
		return value.Valid
	}

	panic(fmt.Sprintf("fortify: %s.%s is a %s, but it must be a *time.Time", f.v.Type(), name, field.Type()))
}

// emailVerified reports whether the user verified their email, as package
// auth reads it: an EmailVerified bool, or else an EmailVerifiedAt time.
func (f fields) emailVerified() bool {
	if field := f.v.FieldByName("EmailVerified"); field.IsValid() && field.Kind() == reflect.Bool {
		return field.Bool()
	}

	return f.set("EmailVerifiedAt")
}

// setText sets a string or *string field.
func (f fields) setText(name, value string) {
	field := f.field(name)
	switch {
	case field.Kind() == reflect.String:
		field.SetString(value)
	case field.Kind() == reflect.Pointer && field.Type().Elem().Kind() == reflect.String:
		field.Set(reflect.ValueOf(&value))
	default:
		panic(fmt.Sprintf("fortify: %s.%s is a %s, but it must be a string", f.v.Type(), name, field.Type()))
	}
}
