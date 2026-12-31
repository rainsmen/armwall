package main

import (
	"fmt"
	"log"
	"strings"
)

func migrateLegacy(s Store) Store {
	if len(s.Subscriptions) == 0 {
		for i, u := range s.SubscriptionURLs {
			s.Subscriptions = append(s.Subscriptions, Subscription{ID: fmt.Sprintf("subsrc-%d", i+1), Name: fmt.Sprintf("订阅 %d", i+1), URL: u, UpdateHours: 6, Enabled: true})
		}
	}
	for i := range s.Nodes {
		s.Nodes[i].Enabled = true
		if s.Nodes[i].SubscriptionID == "" && len(s.Subscriptions) > 0 && len(s.SubscriptionURLs) > 0 && len(s.Nodes[i].ID) >= 4 && s.Nodes[i].ID[:4] == "sub-" {
			s.Nodes[i].SubscriptionID = s.Subscriptions[0].ID
			s.Nodes[i].Group = s.Subscriptions[0].Name
		}
		s.Nodes[i].SortOrder = i
	}
	return s
}

func normalizeStore(s *Store) {
	normalizeRuleSettings(s)
	ensureDefaultBool(&s.AdBlockEnabled, true)
	s.ForceProxyDomains = normalizeForceProxyDomains(s.ForceProxyDomains)
	if err := assignNaivePorts(s); err != nil {
		log.Printf("assignNaivePorts warning: %v", err)
	}
	if s.SchemaVersion < 1 {
		for i := range s.StrategyGroups {
			if s.StrategyGroups[i].Type == "fallback" {
				s.StrategyGroups[i].Type = "urltest"
			}
		}
		s.SchemaVersion = 1
	}
	s.SubscriptionURLs = s.SubscriptionURLs[:0]
	for _, sub := range s.Subscriptions {
		s.SubscriptionURLs = append(s.SubscriptionURLs, sub.URL)
	}
	selectedOK := false
	existingNodes := make(map[string]bool, len(s.Nodes))
	for i := range s.Nodes {
		s.Nodes[i].SortOrder = i
		existingNodes[s.Nodes[i].ID] = true
		if s.Nodes[i].ID == s.SelectedNode && s.Nodes[i].Enabled {
			selectedOK = true
		}
	}
	for i := range s.StrategyGroups {
		group := &s.StrategyGroups[i]
		kept := group.NodeIDs[:0]
		seen := map[string]bool{}
		for _, id := range group.NodeIDs {
			if existingNodes[id] && !seen[id] {
				kept = append(kept, id)
				seen[id] = true
			}
		}
		group.NodeIDs = kept
		if !seen[group.Selected] {
			group.Selected = ""
			if len(group.NodeIDs) > 0 {
				group.Selected = group.NodeIDs[0]
			}
		}
	}
	// Fixed-point loop: disabling a broken detour node can starve a strategy
	// group of enabled members, which in turn can break downstream detour nodes.
	for {
		enabledNodes := enabledNodeSet(*s)
		changed := false
		for i := range s.StrategyGroups {
			group := &s.StrategyGroups[i]
			wantDisabled := !groupMeetsMinSize(*group, enabledNodes)
			if group.Disabled != wantDisabled {
				group.Disabled = wantDisabled
				changed = true
			}
		}
		if len(disableBrokenDetourNodes(s)) > 0 {
			changed = true
		}
		if !changed {
			break
		}
	}
	enabledOutbounds := validOutboundTags(*s)
	if s.TCPOutbound != "" && !enabledOutbounds[s.TCPOutbound] {
		s.TCPOutbound = ""
	}
	if s.UDPOutbound != "" && s.UDPOutbound != "same" && !enabledOutbounds[s.UDPOutbound] {
		s.UDPOutbound = ""
	}
	for i := range s.ACLRules {
		if !enabledOutbounds[s.ACLRules[i].Outbound] {
			s.ACLRules[i].Enabled = false
		}
	}
	selectedOK = false
	for _, node := range s.Nodes {
		if node.ID == s.SelectedNode && node.Enabled {
			selectedOK = true
			break
		}
	}
	normalizeFailoverSettings(&s.Failover, existingNodes)
	// A failover with no distinct enabled backup can never form a chain; keep
	// the settings/list but switch it off so backups remain restorable.
	if s.Failover.Enabled && countEffectiveFailoverBackups(s.Failover, *s) == 0 {
		s.Failover.Enabled = false
	}
	if selectedOK {
		return
	}
	s.SelectedNode = ""
	for _, node := range s.Nodes {
		if node.Enabled {
			s.SelectedNode = node.ID
			break
		}
	}
}

// disableBrokenDetourNodes disables downstream chained nodes whose detour target
// is missing or disabled, preserving Detour so they never silently fall back to
// direct egress. It returns the names of the nodes it disabled.
func disableBrokenDetourNodes(s *Store) []string {
	var disabled []string
	for {
		enabledNodes := make(map[string]bool, len(s.Nodes))
		for _, node := range s.Nodes {
			if node.Enabled {
				enabledNodes[node.ID] = true
			}
		}
		enabledOutbounds := make(map[string]bool, len(enabledNodes)+len(s.StrategyGroups))
		for id := range enabledNodes {
			enabledOutbounds[id] = true
		}
		for _, group := range s.StrategyGroups {
			if group.Disabled {
				continue
			}
			for _, id := range group.NodeIDs {
				if enabledNodes[id] {
					enabledOutbounds[group.ID] = true
					break
				}
			}
		}
		changed := false
		for i := range s.Nodes {
			detour := strings.TrimSpace(s.Nodes[i].Detour)
			if s.Nodes[i].Enabled && detour != "" && (!enabledOutbounds[detour] || detour == s.Nodes[i].ID) {
				s.Nodes[i].Enabled = false
				disabled = append(disabled, s.Nodes[i].Name)
				changed = true
			}
		}
		if !changed {
			return disabled
		}
	}
}
