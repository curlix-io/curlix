package sshproxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

func pendingID(listen, token string) (string, bool) {
	req, err := http.NewRequest(http.MethodGet, "http://"+listen+"/_curlix/statements", nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	var body struct {
		Pending []struct {
			ApprovalID string `json:"approval_id"`
		} `json:"pending"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || len(body.Pending) == 0 {
		return "", false
	}
	return body.Pending[0].ApprovalID, true
}

func decidePending(listen, token, id, action string) error {
	req, err := http.NewRequest(http.MethodPost,
		"http://"+listen+"/_curlix/statements/"+id+"/"+action, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("decide status %d", resp.StatusCode)
	}
	return nil
}
