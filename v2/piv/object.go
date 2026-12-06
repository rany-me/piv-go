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
)

func objectTagList(id uint32) []byte {
	return []byte{
		0x5c, // Tag list
		0x03, // Length of tag
		byte(id >> 16),
		byte(id >> 8),
		byte(id),
	}
}

// ReadObject returns the contents of the PIV data object with the given
// 3-byte ID, without the outer 0x53 tag.
//
// If the object doesn't exist, the returned error wraps ErrNotFound. Some
// objects, such as the Cardholder Iris Images object (0x5fc121), can only be
// read after verifying the PIN on this connection with VerifyPIN.
func (yk *YubiKey) ReadObject(id uint32) ([]byte, error) {
	if id > 0xffffff {
		return nil, fmt.Errorf("invalid object ID 0x%x", id)
	}
	cmd := apdu{
		instruction: insGetData,
		param1:      0x3f,
		param2:      0xff,
		data:        objectTagList(id),
	}
	resp, err := yk.tx.Transmit(cmd)
	if err != nil {
		return nil, fmt.Errorf("command failed: %w", err)
	}
	// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73-4.pdf#page=85
	obj, _, err := unmarshalASN1(resp, 1, 0x13) // tag 0x53
	if err != nil {
		return nil, fmt.Errorf("unmarshaling response: %v", err)
	}
	return obj, nil
}

// WriteObject replaces the contents of the PIV data object with the given
// 3-byte ID, authenticating with the management key on the same transaction.
func (yk *YubiKey) WriteObject(key []byte, id uint32, data []byte) error {
	if id > 0xffffff {
		return fmt.Errorf("invalid object ID 0x%x", id)
	}
	if err := ykAuthenticate(yk.tx, key, yk.rand, yk.version); err != nil {
		return fmt.Errorf("authenticating with management key: %w", err)
	}
	cmd := apdu{
		instruction: insPutData,
		param1:      0x3f,
		param2:      0xff,
		data:        append(objectTagList(id), marshalASN1(0x53, data)...),
	}
	if _, err := yk.tx.Transmit(cmd); err != nil {
		return fmt.Errorf("command failed: %w", err)
	}
	return nil
}

// AuthenticateManagementKey authenticates with the management key on this
// connection without changing anything, which can be used to check whether
// a key (such as DefaultManagementKey) is the one set.
func (yk *YubiKey) AuthenticateManagementKey(key []byte) error {
	return ykAuthenticate(yk.tx, key, yk.rand, yk.version)
}

// scardSharingViolation is SCARD_E_SHARING_VIOLATION.
const scardSharingViolation = 0x8010000B

// IsSharingViolation reports whether err is SCARD_E_SHARING_VIOLATION, which
// Open returns when another process holds the smart card exclusively.
func IsSharingViolation(err error) bool {
	var e *scErr
	return errors.As(err, &e) && e.rc == scardSharingViolation
}
