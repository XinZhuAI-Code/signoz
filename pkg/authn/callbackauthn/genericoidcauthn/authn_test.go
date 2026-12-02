package genericoidcauthn

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInDomain(t *testing.T) {
	assert.True(t, inDomain("a@example.com", "example.com"))
	assert.True(t, inDomain("a@Example.COM", "example.com"))
	assert.False(t, inDomain("a@evil.com", "example.com"))
	assert.False(t, inDomain("a@sub.example.com", "example.com"))
	assert.False(t, inDomain("a@example.com.evil.com", "example.com"))
	assert.False(t, inDomain("example.com", "example.com"))
}

func TestIsTrue(t *testing.T) {
	assert.True(t, isTrue(true))
	assert.True(t, isTrue("TRUE"))
	assert.False(t, isTrue(false))
	assert.False(t, isTrue("yes"))
	assert.False(t, isTrue(nil))
	assert.False(t, isTrue(1))
}

func TestStringList(t *testing.T) {
	assert.Equal(t, []string{"admins"}, stringList("admins"))
	assert.Equal(t, []string{"a", "b"}, stringList([]any{"a", 1, "", "b"}))
	assert.Nil(t, stringList(""))
	assert.Nil(t, stringList(nil))
	assert.Nil(t, stringList(map[string]any{}))
}
