// Package config loads and validates the tinyid configuration file.
//
// Validation is deliberately strict: unknown fields, duplicate client IDs,
// unparseable redirect URIs and a missing issuer are all startup errors.
// The issuer is the single source of truth for every URL tinyid emits.
package config
