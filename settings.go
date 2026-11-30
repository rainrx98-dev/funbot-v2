package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/ethereum/go-ethereum/common"
)

type Settings struct {
	EntryMode   string   `json:"entryMode"`
	ChainID     int64    `json:"chainId"`
	Arena       string   `json:"arena"`
	Master      string   `json:"master"`
	Contract    string   `json:"contract"`
	MasterPlays bool     `json:"masterPlays"`
	Rounds      int      `json:"rounds"`
	All         bool     `json:"all"`
	Selected    []string `json:"selected"`
}

type SettingsStore struct {
	mu     sync.Mutex
	path   string
	macKey []byte
	value  Settings
}

// settingsEnvelope wraps persisted settings with an HMAC so tampering is detected on load.
type settingsEnvelope struct {
	Data []byte `json:"data"`
	MAC  string `json:"mac"`
}

func loadOrCreateMACKey(path string) ([]byte, error) {
	b, err := readPrivateFile(path)
	if err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("设置 MAC 密钥文件损坏，请删除 %s 并重新启动", path)
		}
		return b, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := atomicPrivateWrite(path, key); err != nil {
		return nil, err
	}
	return key, nil
}

func computeSettingsMAC(data, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func LoadSettings(path string, chainID int64) (*SettingsStore, error) {
	defaults := Settings{ChainID: chainID, Arena: Mainnet.Arena.Hex(), MasterPlays: true, Rounds: 12, All: true}

	macKey, err := loadOrCreateMACKey(path + ".mac.key")
	if err != nil {
		return nil, fmt.Errorf("无法初始化设置完整性密钥：%w", err)
	}

	s := &SettingsStore{path: path, macKey: macKey, value: defaults}

	raw, err := readPrivateFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}

	// Prefer new envelope format; fall back to legacy plain JSON on first run after upgrade.
	payload := raw
	var env settingsEnvelope
	if json.Unmarshal(raw, &env) == nil && env.Data != nil && env.MAC != "" {
		expected := computeSettingsMAC(env.Data, macKey)
		if !hmac.Equal([]byte(expected), []byte(env.MAC)) {
			return nil, fmt.Errorf("设置文件完整性校验失败，可能已被篡改：%s", path)
		}
		payload = env.Data
	}

	var v Settings
	if err := json.Unmarshal(payload, &v); err != nil {
		return nil, fmt.Errorf("设置文件损坏：%w", err)
	}
	if v.ChainID != chainID || v.Arena != Mainnet.Arena.Hex() {
		return s, nil
	}
	if err := validateSettings(v); err != nil {
		return nil, err
	}
	s.value = v
	return s, nil
}

func validateSettings(v Settings) error {
	if v.EntryMode != "" && v.EntryMode != "flexible" && v.EntryMode != "together" {
		return fmt.Errorf("入场方式无效")
	}
	if v.Rounds < 1 || v.Rounds > MaxMatchesPerDay {
		return fmt.Errorf("局数要在 1 到 12 之间")
	}
	for _, a := range append(append([]string{}, v.Selected...), v.Contract, v.Master) {
		if a != "" && (!common.IsHexAddress(a) || common.HexToAddress(a) == (common.Address{})) {
			return fmt.Errorf("设置里有无效地址")
		}
	}
	return nil
}

func (s *SettingsStore) Get() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.value
	v.Selected = append([]string{}, v.Selected...)
	return v
}

func (s *SettingsStore) save(v Settings) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	env := settingsEnvelope{Data: data, MAC: computeSettingsMAC(data, s.macKey)}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return atomicPrivateWrite(s.path, b)
}

func (s *SettingsStore) Update(fn func(*Settings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.value
	v.Selected = append([]string{}, v.Selected...)
	fn(&v)
	if err := validateSettings(v); err != nil {
		return err
	}
	if err := s.save(v); err != nil {
		return err
	}
	s.value = v
	return nil
}
