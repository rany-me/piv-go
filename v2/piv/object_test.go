// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package piv

import (
	"errors"
	"fmt"
	"testing"
)

func TestIsSharingViolation(t *testing.T) {
	// As returned by Open: wrapped.
	err := fmt.Errorf("connecting to smart card: %w", &scErr{scardSharingViolation})
	if !IsSharingViolation(err) {
		t.Error("wrapped sharing violation not recognized")
	}
	if IsSharingViolation(&scErr{0x80100069}) { // SCARD_W_REMOVED_CARD
		t.Error("other PC/SC error recognized as a sharing violation")
	}
	if IsSharingViolation(errors.New("the smart card cannot be accessed because of other connections outstanding")) {
		t.Error("matched on the message text")
	}
	if IsSharingViolation(nil) {
		t.Error("nil recognized")
	}
}

func TestSecurityStatusError(t *testing.T) {
	err := fmt.Errorf("reading: %w", &apduErr{0x69, 0x82})
	if !errors.Is(err, ErrSecurityStatus) {
		t.Errorf("0x6982 is not ErrSecurityStatus: %v", err)
	}
	var authErr AuthErr
	if errors.As(err, &authErr) {
		t.Errorf("0x6982 is an AuthErr")
	}
	if errors.Is(&apduErr{0x6a, 0x82}, ErrSecurityStatus) {
		t.Errorf("0x6a82 is ErrSecurityStatus")
	}
}
