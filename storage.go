package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Subscription struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	UpdateHours int       `json:"update_hours"`
	Enabled     bool      `json:"enabled"`
	LastUpdated time.Time `json:"last_updated"`
}

var dbPath = "/var/lib/armwall/armwall.db"

var (
	dbInstance     *sql.DB
	dbInstanceMu   sync.Mutex
	dbInstancePath string
)

func openDB() (*sql.DB, error) {
	dbInstanceMu.Lock()
	defer dbInstanceMu.Unlock()
	if dbInstance != nil && dbInstancePath == dbPath {
		return dbInstance, nil
	}
	if dbInstance != nil {
		_ = dbInstance.Close()
		dbInstance = nil
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0750); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS subscriptions (id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL UNIQUE, update_hours INTEGER NOT NULL DEFAULT 6, enabled INTEGER NOT NULL DEFAULT 1, last_updated TEXT);
CREATE TABLE IF NOT EXISTS nodes (id TEXT PRIMARY KEY, subscription_id TEXT, group_name TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, sort_order INTEGER NOT NULL DEFAULT 0, payload TEXT NOT NULL);`)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	_, _ = db.Exec(`UPDATE nodes SET group_name = COALESCE((SELECT name FROM subscriptions WHERE subscriptions.id = nodes.subscription_id), '') WHERE group_name = '' AND subscription_id <> ''`)
	dbInstance = db
	dbInstancePath = dbPath
	return dbInstance, nil
}

func closeDB() {
	dbInstanceMu.Lock()
	defer dbInstanceMu.Unlock()
	if dbInstance != nil {
		_ = dbInstance.Close()
		dbInstance = nil
		dbInstancePath = ""
	}
}

func backupSQLiteDB(destPath string) (bool, error) {
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0750); err != nil {
		return false, err
	}
	if err := os.Remove(destPath); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	db, err := openDB()
	if err != nil {
		return false, err
	}
	if _, err := db.Exec(`VACUUM INTO ?`, destPath); err != nil {
		return false, fmt.Errorf("backup sqlite db: %w", err)
	}
	if err := os.Chmod(destPath, 0600); err != nil {
		return false, err
	}
	return true, nil
}

func checkpointSQLiteDB() error {
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

func restoreSQLiteDB(srcPath string, existed bool) error {
	closeDB()
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dbPath + suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove sqlite sidecar %s: %w", suffix, err)
		}
	}
	if !existed {
		if err := os.Remove(dbPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove created sqlite db: %w", err)
		}
		return nil
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("read sqlite backup: %w", err)
	}
	if err := writeAtomicFile(dbPath, data, 0600); err != nil {
		return fmt.Errorf("restore sqlite db: %w", err)
	}
	if err := os.Chmod(dbPath, 0600); err != nil {
		return fmt.Errorf("chmod restored sqlite db: %w", err)
	}
	return nil
}

func loadJSON() (Store, error) {
	b, err := os.ReadFile(dataPath)
	if err != nil {
		return Store{}, err
	}
	var s Store
	if err := json.Unmarshal(b, &s); err != nil {
		return Store{}, fmt.Errorf("decode legacy JSON store: %w", err)
	}
	return s, nil
}
func saveJSON(s Store) error {
	if err := os.MkdirAll(filepath.Dir(dataPath), 0750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(dataPath, b, 0600)
}

func loadDB() (Store, error) {
	db, err := openDB()
	if err != nil {
		return Store{}, err
	}
	s := Store{Mode: "bypass_cn"}
	rows, err := db.Query("SELECT key,value FROM settings")
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return s, err
		}
		switch k {
		case "revision":
			s.Revision, _ = strconv.ParseInt(v, 10, 64)
		case "schema_version":
			s.SchemaVersion, _ = strconv.Atoi(v)
		case "mode":
			s.Mode = v
		case "proxy_port":
			s.ProxyPort, _ = strconv.Atoi(v)
		case "selected_node":
			s.SelectedNode = v
		case "prefer_external_naive":
			enabled, err := strconv.ParseBool(v)
			if err != nil {
				rows.Close()
				return s, err
			}
			s.PreferExternalNaive = enabled
		case "update_hours":
			s.UpdateHours, _ = strconv.Atoi(v)
		case "log_level":
			s.LogLevel = v
		case "rule_update_hours":
			s.RuleUpdateHours, _ = strconv.Atoi(v)
		case "rule_backups":
			if err := json.Unmarshal([]byte(v), &s.RuleBackups); err != nil {
				rows.Close()
				return s, err
			}
		case "rule_settings":
			if err := json.Unmarshal([]byte(v), &s.RuleSettings); err != nil {
				rows.Close()
				return s, err
			}
		case "strategy_groups":
			if err := json.Unmarshal([]byte(v), &s.StrategyGroups); err != nil {
				rows.Close()
				return s, err
			}
		case "tcp_outbound":
			s.TCPOutbound = v
		case "udp_outbound":
			s.UDPOutbound = v
		case "acl_rules":
			if err := json.Unmarshal([]byte(v), &s.ACLRules); err != nil {
				rows.Close()
				return s, err
			}
		case "dns":
			if err := json.Unmarshal([]byte(v), &s.DNS); err != nil {
				rows.Close()
				return s, err
			}
		case "ad_block_enabled":
			enabled, err := strconv.ParseBool(v)
			if err != nil {
				rows.Close()
				return s, err
			}
			s.AdBlockEnabled = &enabled
		case "force_proxy_domains":
			if err := json.Unmarshal([]byte(v), &s.ForceProxyDomains); err != nil {
				rows.Close()
				return s, err
			}
		case "failover":
			if err := json.Unmarshal([]byte(v), &s.Failover); err != nil {
				rows.Close()
				return s, err
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return s, err
	}
	rows.Close()
	ss, err := db.Query("SELECT id,name,url,update_hours,enabled,last_updated FROM subscriptions ORDER BY name")
	if err != nil {
		return s, err
	}
	for ss.Next() {
		var sub Subscription
		var enabled int
		var stamp sql.NullString
		if err := ss.Scan(&sub.ID, &sub.Name, &sub.URL, &sub.UpdateHours, &enabled, &stamp); err != nil {
			ss.Close()
			return s, err
		}
		sub.Enabled = enabled != 0
		if stamp.Valid {
			sub.LastUpdated, _ = time.Parse(time.RFC3339Nano, stamp.String)
		}
		s.Subscriptions = append(s.Subscriptions, sub)
		s.SubscriptionURLs = append(s.SubscriptionURLs, sub.URL)
	}
	if err := ss.Err(); err != nil {
		ss.Close()
		return s, err
	}
	ss.Close()
	ns, err := db.Query("SELECT id,subscription_id,group_name,enabled,sort_order,payload FROM nodes ORDER BY sort_order,id")
	if err != nil {
		return s, err
	}
	for ns.Next() {
		var n Node
		var subID, group, payload string
		var enabled int
		var order int
		if err := ns.Scan(&n.ID, &subID, &group, &enabled, &order, &payload); err != nil {
			ns.Close()
			return s, err
		}
		if err := json.Unmarshal([]byte(payload), &n); err != nil {
			ns.Close()
			log.Printf("corrupted node payload refused (id=%s): %v", n.ID, err)
			return s, fmt.Errorf("corrupted node payload %s: %w", n.ID, err)
		}
		n.SubscriptionID = subID
		n.Group = group
		n.Enabled = enabled != 0
		n.SortOrder = order
		s.Nodes = append(s.Nodes, n)
	}
	if err := ns.Err(); err != nil {
		ns.Close()
		return s, err
	}
	ns.Close()
	return s, nil
}

func saveDB(s Store) error {
	return saveDBPtr(&s)
}

func storeSettingsMap(s Store) map[string]string {
	backups, _ := json.Marshal(s.RuleBackups)
	ruleSettings, _ := json.Marshal(s.RuleSettings)
	groups, _ := json.Marshal(s.StrategyGroups)
	aclRules, _ := json.Marshal(s.ACLRules)
	dnsSettings, _ := json.Marshal(s.DNS)
	forceProxyDomains, _ := json.Marshal(s.ForceProxyDomains)
	failoverSettings, _ := json.Marshal(s.Failover)
	return map[string]string{
		"revision":              strconv.FormatInt(s.Revision, 10),
		"schema_version":        strconv.Itoa(s.SchemaVersion),
		"mode":                  s.Mode,
		"proxy_port":            strconv.Itoa(s.ProxyPort),
		"selected_node":         s.SelectedNode,
		"prefer_external_naive": strconv.FormatBool(s.PreferExternalNaive),
		"update_hours":          strconv.Itoa(s.UpdateHours),
		"log_level":             s.LogLevel,
		"rule_update_hours":     strconv.Itoa(s.RuleUpdateHours),
		"rule_backups":          string(backups),
		"rule_settings":         string(ruleSettings),
		"strategy_groups":       string(groups),
		"tcp_outbound":          s.TCPOutbound,
		"udp_outbound":          s.UDPOutbound,
		"acl_rules":             string(aclRules),
		"dns":                   string(dnsSettings),
		"ad_block_enabled":      strconv.FormatBool(boolValue(s.AdBlockEnabled, true)),
		"force_proxy_domains":   string(forceProxyDomains),
		"failover":              string(failoverSettings),
	}
}

func subscriptionsEqual(a, b []Subscription) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Name != b[i].Name || a[i].URL != b[i].URL ||
			a[i].UpdateHours != b[i].UpdateHours || a[i].Enabled != b[i].Enabled ||
			!a[i].LastUpdated.Equal(b[i].LastUpdated) {
			return false
		}
	}
	return true
}

func saveStoreDiff(previous Store, next Store) error {
	return saveStoreDiffPtr(previous, &next)
}

// saveStoreDiffPtr persists next using row-level diffs against previous while
// still monotonically incrementing revision from the DB's current revision.
// Falls back to a full rewrite when previous.Revision does not match the DB.
func saveStoreDiffPtr(previous Store, sp *Store) error {
	s := *sp
	db, err := openDB()
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var currentRev int64
	var revText string
	if qErr := tx.QueryRow("SELECT value FROM settings WHERE key = 'revision'").Scan(&revText); qErr == nil {
		currentRev, _ = strconv.ParseInt(revText, 10, 64)
	}
	s.Revision = currentRev + 1
	fullRewrite := previous.Revision == 0 || currentRev != previous.Revision
	nextSettings := storeSettingsMap(s)
	if fullRewrite {
		if _, err = tx.Exec("DELETE FROM settings"); err != nil {
			return err
		}
		for k, v := range nextSettings {
			if _, err = tx.Exec("INSERT INTO settings(key,value) VALUES(?,?)", k, v); err != nil {
				return err
			}
		}
		if _, err = tx.Exec("DELETE FROM subscriptions"); err != nil {
			return err
		}
		for _, sub := range s.Subscriptions {
			enabled := 0
			if sub.Enabled {
				enabled = 1
			}
			if _, err = tx.Exec("INSERT INTO subscriptions(id,name,url,update_hours,enabled,last_updated) VALUES(?,?,?,?,?,?)", sub.ID, sub.Name, sub.URL, sub.UpdateHours, enabled, sub.LastUpdated.Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		if _, err = tx.Exec("DELETE FROM nodes"); err != nil {
			return err
		}
		for i, n := range s.Nodes {
			payload, err := json.Marshal(n)
			if err != nil {
				return fmt.Errorf("marshal node %s: %w", n.ID, err)
			}
			enabled := 0
			if n.Enabled {
				enabled = 1
			}
			if _, err = tx.Exec("INSERT INTO nodes(id,subscription_id,group_name,enabled,sort_order,payload) VALUES(?,?,?,?,?,?)", n.ID, n.SubscriptionID, n.Group, enabled, i, string(payload)); err != nil {
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		sp.Revision = s.Revision
		return nil
	}

	prevSettings := storeSettingsMap(previous)
	for k, v := range nextSettings {
		if k == "revision" || prevSettings[k] != v {
			if _, err = tx.Exec("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v); err != nil {
				return err
			}
		}
	}
	if !subscriptionsEqual(previous.Subscriptions, s.Subscriptions) {
		if _, err = tx.Exec("DELETE FROM subscriptions"); err != nil {
			return err
		}
		for _, sub := range s.Subscriptions {
			enabled := 0
			if sub.Enabled {
				enabled = 1
			}
			if _, err = tx.Exec("INSERT INTO subscriptions(id,name,url,update_hours,enabled,last_updated) VALUES(?,?,?,?,?,?)", sub.ID, sub.Name, sub.URL, sub.UpdateHours, enabled, sub.LastUpdated.Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
	}
	type nodeRow struct {
		subID   string
		group   string
		enabled int
		order   int
		payload string
	}
	prevNodes := make(map[string]nodeRow, len(previous.Nodes))
	for i, n := range previous.Nodes {
		p, err := json.Marshal(n)
		if err != nil {
			return fmt.Errorf("marshal previous node %s: %w", n.ID, err)
		}
		en := 0
		if n.Enabled {
			en = 1
		}
		prevNodes[n.ID] = nodeRow{subID: n.SubscriptionID, group: n.Group, enabled: en, order: i, payload: string(p)}
	}
	nextIDs := make(map[string]bool, len(s.Nodes))
	for i, n := range s.Nodes {
		nextIDs[n.ID] = true
		p, err := json.Marshal(n)
		if err != nil {
			return fmt.Errorf("marshal node %s: %w", n.ID, err)
		}
		en := 0
		if n.Enabled {
			en = 1
		}
		ps := string(p)
		old, existed := prevNodes[n.ID]
		if !existed {
			if _, err = tx.Exec("INSERT INTO nodes(id,subscription_id,group_name,enabled,sort_order,payload) VALUES(?,?,?,?,?,?)", n.ID, n.SubscriptionID, n.Group, en, i, ps); err != nil {
				return err
			}
			continue
		}
		if old.subID != n.SubscriptionID || old.group != n.Group || old.enabled != en || old.payload != ps {
			if _, err = tx.Exec("UPDATE nodes SET subscription_id=?, group_name=?, enabled=?, sort_order=?, payload=? WHERE id=?", n.SubscriptionID, n.Group, en, i, ps, n.ID); err != nil {
				return err
			}
		} else if old.order != i {
			if _, err = tx.Exec("UPDATE nodes SET sort_order=? WHERE id=?", i, n.ID); err != nil {
				return err
			}
		}
	}
	for id := range prevNodes {
		if !nextIDs[id] {
			if _, err = tx.Exec("DELETE FROM nodes WHERE id=?", id); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	sp.Revision = s.Revision
	return nil
}

// saveDBPtr writes the store and advances the persisted revision strictly
// monotonically from the revision already in the database (never from the
// possibly stale/imported s.Revision). On success s.Revision holds the value
// that was stored.
func saveDBPtr(sp *Store) error {
	s := *sp
	db, err := openDB()
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	backups, _ := json.Marshal(s.RuleBackups)
	ruleSettings, _ := json.Marshal(s.RuleSettings)
	groups, _ := json.Marshal(s.StrategyGroups)
	aclRules, _ := json.Marshal(s.ACLRules)
	dnsSettings, _ := json.Marshal(s.DNS)
	forceProxyDomains, _ := json.Marshal(s.ForceProxyDomains)
	failoverSettings, _ := json.Marshal(s.Failover)
	var currentRev int64
	var revText string
	if qErr := tx.QueryRow("SELECT value FROM settings WHERE key = 'revision'").Scan(&revText); qErr == nil {
		currentRev, _ = strconv.ParseInt(revText, 10, 64)
	}
	s.Revision = currentRev + 1
	if _, err = tx.Exec("DELETE FROM settings"); err != nil {
		return err
	}
	settings := map[string]string{"revision": strconv.FormatInt(s.Revision, 10), "schema_version": strconv.Itoa(s.SchemaVersion), "mode": s.Mode, "proxy_port": strconv.Itoa(s.ProxyPort), "selected_node": s.SelectedNode, "prefer_external_naive": strconv.FormatBool(s.PreferExternalNaive), "update_hours": strconv.Itoa(s.UpdateHours), "log_level": s.LogLevel, "rule_update_hours": strconv.Itoa(s.RuleUpdateHours), "rule_backups": string(backups), "rule_settings": string(ruleSettings), "strategy_groups": string(groups), "tcp_outbound": s.TCPOutbound, "udp_outbound": s.UDPOutbound, "acl_rules": string(aclRules), "dns": string(dnsSettings), "ad_block_enabled": strconv.FormatBool(boolValue(s.AdBlockEnabled, true)), "force_proxy_domains": string(forceProxyDomains), "failover": string(failoverSettings)}
	for k, v := range settings {
		if _, err = tx.Exec("INSERT INTO settings(key,value) VALUES(?,?)", k, v); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM subscriptions"); err != nil {
		return err
	}
	for _, sub := range s.Subscriptions {
		enabled := 0
		if sub.Enabled {
			enabled = 1
		}
		if _, err = tx.Exec("INSERT INTO subscriptions(id,name,url,update_hours,enabled,last_updated) VALUES(?,?,?,?,?,?)", sub.ID, sub.Name, sub.URL, sub.UpdateHours, enabled, sub.LastUpdated.Format(time.RFC3339Nano)); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM nodes"); err != nil {
		return err
	}
	for i, n := range s.Nodes {
		payload, err := json.Marshal(n)
		if err != nil {
			return fmt.Errorf("marshal node %s: %w", n.ID, err)
		}
		enabled := 0
		if n.Enabled {
			enabled = 1
		}
		if _, err = tx.Exec("INSERT INTO nodes(id,subscription_id,group_name,enabled,sort_order,payload) VALUES(?,?,?,?,?,?)", n.ID, n.SubscriptionID, n.Group, enabled, i, string(payload)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	sp.Revision = s.Revision
	return nil
}
