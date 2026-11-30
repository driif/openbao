// Copyright (c) The OpenBao Contributors
// SPDX-License-Identifier: MPL-2.0

package transit

import (
	"context"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/builtin/logical/transit/kmip"
)

// getKmipConfig retrieves the KMIP server configuration from storage
func (b *backend) getKmipConfig(ctx context.Context, s logical.Storage) (kmip.ServerConfig, error) {
	entry, err := s.Get(ctx, kmip.ConfigStoragePath)
	if err != nil {
		return kmip.ServerConfig{}, err
	}
	if entry == nil {
		return kmip.ServerConfig{}, nil
	}

	var cfg kmip.ServerConfig
	if err := entry.DecodeJSON(&cfg); err != nil {
		return kmip.ServerConfig{}, err
	}

	return cfg, nil
}
