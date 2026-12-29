package main

import (
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	statusOnline  = "online"
	statusOffline = "offline"
)

var errServiceNotFound = errors.New("service not found or offline")

type Registry struct {
	db *gorm.DB
}

func NewRegistry(db *gorm.DB) *Registry {
	return &Registry{db: db}
}

func (r *Registry) UpsertService(name, publicKey string, virtualPort int, sessionID string) error {
	svc := Service{
		Name:        name,
		PublicKey:   publicKey,
		VirtualPort: virtualPort,
		Status:      statusOnline,
		SessionID:   sessionID,
		LastSeen:    time.Now(),
	}
	return r.db.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "name"}, {Name: "virtual_port"}},
		DoUpdates: clause.Assignments(map[string]any{
			"public_key": publicKey,
			"status":     statusOnline,
			"session_id": sessionID,
			"last_seen":  time.Now(),
			"deleted_at": nil,
		}),
	}).Create(&svc).Error
}

// UpsertServices records the cold catalog entries for one agent session in a
// single transaction. ready marks ports whose local target is currently
// reachable; everything else is stored as offline.
func (r *Registry) UpsertServices(name, publicKey, sessionID string, services []ServiceDeclaration, ready map[int]bool) error {
	if r == nil || r.db == nil {
		return nil
	}
	now := time.Now()
	return r.db.Transaction(func(tx *gorm.DB) error {
		for _, svc := range services {
			status := statusOffline
			if ready[svc.VirtualPort] {
				status = statusOnline
			}
			row := Service{
				Name:        name,
				PublicKey:   publicKey,
				VirtualPort: svc.VirtualPort,
				Status:      status,
				SessionID:   sessionID,
				LastSeen:    now,
			}
			if err := tx.Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "name"}, {Name: "virtual_port"}},
				DoUpdates: clause.Assignments(map[string]any{
					"public_key": publicKey,
					"status":     status,
					"session_id": sessionID,
					"last_seen":  now,
					"deleted_at": nil,
				}),
			}).Create(&row).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// SetServiceReadiness updates the cold status of the declared ports for a
// name. Snapshot semantics: ports present in ready become online, the rest of
// declaredPorts become offline. Offline rows keep their last_seen from the
// last time they were online so the TTL sweeper can expire them.
func (r *Registry) SetServiceReadiness(name string, declaredPorts []int, ready map[int]bool) error {
	if r == nil || r.db == nil {
		return nil
	}
	now := time.Now()
	return r.db.Transaction(func(tx *gorm.DB) error {
		for _, port := range declaredPorts {
			if ready[port] {
				if err := tx.Model(&Service{}).
					Where("name = ? AND virtual_port = ?", name, port).
					Updates(map[string]any{"status": statusOnline, "last_seen": now}).Error; err != nil {
					return err
				}
				continue
			}
			if err := tx.Model(&Service{}).
				Where("name = ? AND virtual_port = ?", name, port).
				Update("status", statusOffline).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// MarkAllServicesOffline reconciles the cold catalog after a node restart:
// no agent session survives a process restart, so every persisted online row
// is stale until its agent reconnects.
func (r *Registry) MarkAllServicesOffline() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Model(&Service{}).Where("status = ?", statusOnline).Update("status", statusOffline).Error
}

// PruneServices deletes offline rows older than cutoff and then enforces
// maxRows by deleting the oldest offline rows. Active (online) rows are never
// pruned here; they are bounded by MaxOnlineServices in the directory.
func (r *Registry) PruneServices(cutoff time.Time, maxRows int) error {
	if r == nil || r.db == nil {
		return nil
	}
	if err := r.db.Unscoped().
		Where("status = ? AND last_seen < ?", statusOffline, cutoff).
		Delete(&Service{}).Error; err != nil {
		return err
	}
	if maxRows <= 0 {
		return nil
	}
	var total int64
	if err := r.db.Model(&Service{}).Count(&total).Error; err != nil {
		return err
	}
	excess := int(total) - maxRows
	if excess <= 0 {
		return nil
	}
	sub := r.db.Unscoped().Model(&Service{}).
		Select("id").
		Where("status = ?", statusOffline).
		Order("last_seen asc").
		Limit(excess)
	return r.db.Unscoped().Where("id IN (?)", sub).Delete(&Service{}).Error
}

func (r *Registry) MarkSessionOffline(sessionID string) error {
	return r.db.Model(&Service{}).
		Where("session_id = ?", sessionID).
		Update("status", statusOffline).Error
}

func (r *Registry) Heartbeat(sessionID string) error {
	return r.db.Model(&Service{}).
		Where("session_id = ?", sessionID).
		Updates(map[string]any{"last_seen": time.Now(), "status": statusOnline}).Error
}

func (r *Registry) Lookup(name string, virtualPort int) (*Service, error) {
	var svc Service
	err := r.db.Where("name = ? AND virtual_port = ? AND status = ?", name, virtualPort, statusOnline).
		Order("id desc").First(&svc).Error
	if err != nil {
		return nil, errServiceNotFound
	}
	return &svc, nil
}

func (r *Registry) ListServices() ([]Service, error) {
	services := []Service{}
	err := r.db.Limit(200).Order("id desc").Find(&services).Error
	return services, err
}

func (r *Registry) CountOnlineServices() (int64, error) {
	var count int64
	err := r.db.Model(&Service{}).Where("status = ?", statusOnline).Count(&count).Error
	return count, err
}

func (r *Registry) UpsertNodeKey(name, publicKey, role string, enabled bool) error {
	key := NodeKey{Name: name, PublicKey: publicKey, Role: role, Enabled: enabled}
	return r.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "public_key"}},
		DoUpdates: clause.Assignments(map[string]any{"name": name, "role": role}),
	}).Create(&key).Error
}

func (r *Registry) FindNodeKey(publicKey string) (*NodeKey, error) {
	var key NodeKey
	if err := r.db.Where("public_key = ?", publicKey).First(&key).Error; err != nil {
		return nil, err
	}
	return &key, nil
}

func (r *Registry) SetNodeKeyEnabled(publicKey string, enabled bool) error {
	return r.db.Model(&NodeKey{}).
		Where("public_key = ?", publicKey).
		Update("enabled", enabled).Error
}

func (r *Registry) ListNodeKeys() ([]NodeKey, error) {
	keys := []NodeKey{}
	err := r.db.Limit(200).Order("id desc").Find(&keys).Error
	return keys, err
}
