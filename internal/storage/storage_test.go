package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flowstore/internal/erasure"
	"lukechampine.com/blake3"
)

func TestFileShardStoreRoundtrip(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "flowstore_shardstore_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	store, err := NewFileShardStore(tempDir)
	if err != nil {
		t.Fatalf("NewFileShardStore failed: %v", err)
	}
	defer store.Close()

	payload := []byte("Opaque shard payload stored on an autonomous peer machine.")
	checksum := blake3.Sum256(payload)

	shard := erasure.Shard{
		Index:        3,
		Data:         payload,
		Checksum:     checksum,
		OriginalSize: 1024,
	}

	routingID := "a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0"

	// Put
	if err := store.Put(routingID, shard); err != nil {
		t.Fatalf("Put failed: %v", err)
	}

	// Has
	if !store.Has(routingID) {
		t.Fatal("expected store.Has to return true")
	}

	// Get
	retrieved, err := store.Get(routingID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if retrieved.Index != shard.Index {
		t.Fatalf("index mismatch: %d != %d", retrieved.Index, shard.Index)
	}
	if !bytes.Equal(retrieved.Data, shard.Data) {
		t.Fatal("retrieved shard data mismatch")
	}
	if retrieved.Checksum != shard.Checksum {
		t.Fatal("checksum mismatch")
	}

	// List
	list, err := store.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(list) != 1 || list[0] != routingID {
		t.Fatalf("unexpected list output: %v", list)
	}

	// Delete
	if err := store.Delete(routingID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if store.Has(routingID) {
		t.Fatal("shard still exists after delete")
	}
}

func TestNodeDBOperations(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "flowstore_nodedb_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	dbPath := filepath.Join(tempDir, "node.db")
	db, err := OpenNodeDB(dbPath)
	if err != nil {
		t.Fatalf("OpenNodeDB failed: %v", err)
	}
	defer db.Close()

	routingID := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	if err := db.RecordShard(routingID, 65536, "checksum-blake3", 24*time.Hour); err != nil {
		t.Fatalf("RecordShard failed: %v", err)
	}

	meta, err := db.GetShardMeta(routingID)
	if err != nil {
		t.Fatalf("GetShardMeta failed: %v", err)
	}

	if meta.Size != 65536 {
		t.Fatalf("expected size 65536, got %d", meta.Size)
	}
	if meta.Checksum != "checksum-blake3" {
		t.Fatalf("expected checksum 'checksum-blake3', got %s", meta.Checksum)
	}

	usage, count, err := db.TotalUsage()
	if err != nil {
		t.Fatalf("TotalUsage failed: %v", err)
	}
	if usage != 65536 || count != 1 {
		t.Fatalf("unexpected usage: %d bytes, %d count", usage, count)
	}

	if err := db.DeleteShard(routingID); err != nil {
		t.Fatalf("DeleteShard failed: %v", err)
	}

	_, err = db.GetShardMeta(routingID)
	if err == nil {
		t.Fatal("expected error getting deleted shard, got nil")
	}
}

func TestValidateRoutingIDRequiresCanonicalLowercaseHex(t *testing.T) {
	valid := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := validateRoutingID(valid); err != nil {
		t.Fatalf("valid routing ID rejected: %v", err)
	}

	invalidIDs := []string{
		"",
		valid[:63],
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
		"../escape",
	}
	for _, routingID := range invalidIDs {
		if err := validateRoutingID(routingID); !errors.Is(err, ErrInvalidRoutingID) {
			t.Errorf("validateRoutingID(%q) error = %v, want ErrInvalidRoutingID", routingID, err)
		}
	}
}

func TestFileShardStoreRejectsPathTraversalRoutingID(t *testing.T) {
	tempDir := t.TempDir()
	root := filepath.Join(tempDir, "nested", "shards")
	store, err := NewFileShardStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	data := []byte("path traversal must not escape the shard store")
	shard := erasure.Shard{
		Index:        0,
		Data:         data,
		Checksum:     blake3.Sum256(data),
		OriginalSize: uint64(len(data)),
	}
	const maliciousID = "../escape"
	escapePath := filepath.Join(tempDir, "escape.shard")

	if err := store.Put(maliciousID, shard); !errors.Is(err, ErrInvalidRoutingID) {
		t.Fatalf("Put with traversal ID error = %v, want ErrInvalidRoutingID", err)
	}
	if store.Has(maliciousID) {
		t.Fatal("Has accepted a traversal-shaped routing ID")
	}
	if _, err := store.Get(maliciousID); !errors.Is(err, ErrInvalidRoutingID) {
		t.Fatalf("Get with traversal ID error = %v, want ErrInvalidRoutingID", err)
	}
	if err := store.Delete(maliciousID); !errors.Is(err, ErrInvalidRoutingID) {
		t.Fatalf("Delete with traversal ID error = %v, want ErrInvalidRoutingID", err)
	}
	if _, err := os.Stat(escapePath); !os.IsNotExist(err) {
		t.Fatalf("traversal-shaped ID touched outside path %q (stat error %v)", escapePath, err)
	}
}
