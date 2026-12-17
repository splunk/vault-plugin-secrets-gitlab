// Copyright 2021 Splunk Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gitlabtoken

import (
	"context"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// Schema for the token. This will map the fields coming in from the
// vault request field map.
var accessTokenSchema = map[string]*framework.FieldSchema{
	"id": {
		Type:        framework.TypeInt,
		Description: "Project ID to create a project access token for",
	},
	fieldName: {
		Type:        framework.TypeString,
		Description: "The name of the project access token",
	},
	fieldScopes: {
		Type:        framework.TypeCommaStringSlice,
		Description: "List of scopes",
	},
	"expires_at": {
		Type:        framework.TypeTime,
		Description: "The token expires at midnight UTC on that date",
	},
	fieldAccessLevel: {
		Type:        framework.TypeInt,
		Description: "access level of project access token",
	},
}

func tokenDetails(pat *PAT) map[string]any {
	d := map[string]any{
		pathPatternToken: pat.Token,
		"id":             pat.ID,
		fieldName:        pat.Name,
		fieldScopes:      pat.Scopes,
		fieldAccessLevel: pat.AccessLevel,
	}

	if pat.ExpiresAt != nil {
		d["expires_at"] = time.Time(*pat.ExpiresAt)
	}

	return d
}

func (b *GitlabBackend) pathTokenCreate(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	gc, err := b.getClient(ctx, req.Storage)
	if err != nil {
		return logical.ErrorResponse("failed to obtain gitlab client - %s", err.Error()), nil
	}

	var tokenStorage TokenStorageEntry
	tokenStorage.retrieve(data)

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return logical.ErrorResponse("failed to obtain GitLab config - %s", err.Error()), nil
	}

	if config == nil {
		return logical.ErrorResponse("GitLab backend configuration has not been set up"), nil
	}

	err = tokenStorage.assertValid(config.MaxTTL, config.AllowOwnerLevel)
	if err != nil {
		return logical.ErrorResponse("Failed to validate - " + err.Error()), nil
	}

	b.Logger().Debug("generating access token", "id", tokenStorage.BaseTokenStorage.ID,
		fieldName, tokenStorage.BaseTokenStorage.Name, fieldScopes, tokenStorage.BaseTokenStorage.Scopes)

	pat, err := gc.CreateProjectAccessToken(&tokenStorage.BaseTokenStorage, tokenStorage.ExpiresAt)
	if err != nil {
		return logical.ErrorResponse("Failed to create a token - " + err.Error()), nil
	}

	return &logical.Response{Data: tokenDetails(pat)}, nil
}

// There is a correctness check that verifies there is an ExistenceFunc for all
// the paths that have a CreateOperation, so we must define a stub one to pass
// that if needed.
func (b *GitlabBackend) pathTokenExistenceCheck() framework.ExistenceFunc {
	return func(_ context.Context, _ *logical.Request, _ *framework.FieldData) (bool, error) {
		return false, nil
	}
}

// Set up the paths for the roles within vault.
func pathToken(b *GitlabBackend) []*framework.Path {
	paths := []*framework.Path{
		{
			Pattern:        pathPatternToken,
			Fields:         accessTokenSchema,
			ExistenceCheck: b.pathTokenExistenceCheck(),
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{

					Callback: b.pathTokenCreate,
					Summary:  "Create a project access token",
					Examples: tokenExamples,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.pathTokenCreate,
				},
			},
			HelpSynopsis:    pathTokenHelpSyn,
			HelpDescription: pathTokenHelpDesc,
		},
	}

	return paths
}

//nolint:gosec
const pathTokenHelpSyn = `Generate a project access token for a given project with token name, scopes.`
const pathTokenHelpDesc = `
This path allows you to generate a project access token. You must supply a project id to generate a token for, a name, which 
will be used as a name field in Gitlab, and scopes for the generated project access token.
`

var tokenExamples = []framework.RequestExample{
	{
		Description: "Create a project access token",
		Data: map[string]any{
			"id":        1,
			fieldName:   "MyProjectAccessToken",
			fieldScopes: []string{scopeReadAPI, scopeReadRepository},
		},
	},
}
