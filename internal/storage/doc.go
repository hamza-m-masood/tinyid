// Package storage defines the persistence interfaces and their in-memory
// implementations.
//
// Everything goes through an interface from the first commit so that swapping
// in durable storage later is a new implementation rather than a rewrite.
// Note that in-memory stores are single-replica only: an authorization code
// issued by one instance cannot be redeemed against another.
package storage
