package service

import (
	"context"
	"path/filepath"
	"sort"
	"testing"
	"time"

	apprepo "github.com/Tencent/WeKnora/internal/application/repository"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// TestListPages_FolderRecursiveMatchesFolderPageCount pins the contract a
// folder tab relies on: listing a folder with folder_recursive returns exactly
// the pages its recursive page_count from ListChildFolders reports, including
// pages filed in subfolders and excluding archived pages. The exact filter
// keeps its old meaning.
func TestListPages_FolderRecursiveMatchesFolderPageCount(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "wiki.db")), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, db.AutoMigrate(&types.WikiFolder{}, &types.WikiPage{}))

	ctx := context.Background()
	const kb = "kb-recursive"
	now := time.Now()
	folders := []*types.WikiFolder{
		{ID: "f-ai", ParentID: types.WikiFolderRootID, Name: "人工智能", Path: "人工智能", Depth: 1},
		{ID: "f-llm", ParentID: "f-ai", Name: "LLM", Path: "人工智能/LLM", Depth: 2},
		{ID: "f-agent", ParentID: "f-llm", Name: "Agent", Path: "人工智能/LLM/Agent", Depth: 3},
		// Shares a name prefix with 人工智能 but is not inside it.
		{ID: "f-ai2", ParentID: types.WikiFolderRootID, Name: "人工智能伦理", Path: "人工智能伦理", Depth: 1},
		{ID: "f-people", ParentID: types.WikiFolderRootID, Name: "人物", Path: "人物", Depth: 1},
	}
	for _, f := range folders {
		f.TenantID, f.KnowledgeBaseID, f.CreatedAt, f.UpdatedAt = 1, kb, now, now
		require.NoError(t, db.Create(f).Error)
	}
	page := func(slug, folderID, status string) *types.WikiPage {
		return &types.WikiPage{
			ID: uuid.NewString(), TenantID: 1, KnowledgeBaseID: kb,
			Slug: slug, Title: slug, PageType: types.WikiPageTypeEntity, Status: status,
			FolderID: folderID, Version: 1, CreatedAt: now, UpdatedAt: now,
		}
	}
	for _, p := range []*types.WikiPage{
		page("entity/ai-direct", "f-ai", types.WikiPageStatusPublished),
		page("entity/llm", "f-llm", types.WikiPageStatusPublished),
		page("entity/agent", "f-agent", types.WikiPageStatusDraft),
		page("entity/ai-archived", "f-agent", types.WikiPageStatusArchived),
		page("entity/ethics", "f-ai2", types.WikiPageStatusPublished),
		page("entity/person", "f-people", types.WikiPageStatusPublished),
		page("entity/loose", types.WikiFolderRootID, types.WikiPageStatusPublished),
	} {
		require.NoError(t, db.Create(p).Error)
	}

	svc := NewWikiPageService(apprepo.NewWikiPageRepository(db), nil, nil, nil, nil, nil)
	list := func(folderID string, recursive bool, page, pageSize int) *types.WikiPageListResponse {
		t.Helper()
		resp, err := svc.ListPages(ctx, &types.WikiPageListRequest{
			KnowledgeBaseID: kb, FolderID: &folderID, FolderRecursive: recursive,
			Page: page, PageSize: pageSize, SortBy: "title", SortOrder: "asc",
		})
		require.NoError(t, err)
		return resp
	}
	slugs := func(resp *types.WikiPageListResponse) []string {
		out := make([]string, 0, len(resp.Pages))
		for _, p := range resp.Pages {
			out = append(out, p.Slug)
		}
		sort.Strings(out)
		return out
	}

	roots, err := svc.ListChildFolders(ctx, kb, types.WikiFolderRootID, nil)
	require.NoError(t, err)
	counts := map[string]int64{}
	for _, f := range roots {
		counts[f.ID] = f.PageCount
	}

	ai := list("f-ai", true, 1, 50)
	assert.Equal(t, []string{"entity/agent", "entity/ai-direct", "entity/llm"}, slugs(ai))
	assert.Equal(t, counts["f-ai"], ai.Total, "listing total must equal the tab's page_count")
	assert.Equal(t, int64(3), ai.Total)

	people := list("f-people", true, 1, 50)
	assert.Equal(t, counts["f-people"], people.Total)

	// A subfolder lists its own subtree only.
	assert.Equal(t, []string{"entity/agent", "entity/llm"}, slugs(list("f-llm", true, 1, 50)))

	// Pagination works on the recursive set.
	first := list("f-ai", true, 1, 2)
	second := list("f-ai", true, 2, 2)
	assert.Equal(t, int64(3), first.Total)
	assert.Len(t, first.Pages, 2)
	assert.Len(t, second.Pages, 1)

	// Exact filter is unchanged: direct placement only, archived included.
	assert.Equal(t, []string{"entity/ai-direct"}, slugs(list("f-ai", false, 1, 50)))
	assert.Equal(t, []string{"entity/agent", "entity/ai-archived"}, slugs(list("f-agent", false, 1, 50)))

	// A recursive root filter is the whole KB minus archived pages.
	assert.Equal(t, int64(6), list(types.WikiFolderRootID, true, 1, 50).Total)

	// An unknown folder finds nothing rather than everything.
	assert.Equal(t, int64(0), list("f-missing", true, 1, 50).Total)

	// Search query composes with recursive folder filtering.
	aiFolder := "f-ai"
	searched, err := svc.ListPages(ctx, &types.WikiPageListRequest{
		KnowledgeBaseID: kb, FolderID: &aiFolder, FolderRecursive: true,
		Query: "agent", Page: 1, PageSize: 50,
	})
	require.NoError(t, err)
	assert.Equal(t, int64(1), searched.Total)
	assert.Equal(t, []string{"entity/agent"}, slugs(searched))
}
