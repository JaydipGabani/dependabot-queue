package github

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

type obj = map[string]any

const (
	testRepo = "open-policy-agent/gatekeeper"
	base     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	head     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ancestor = "cccccccccccccccccccccccccccccccccccccccc"
	ref      = "dependabot/go_modules/example.com/module-1.2.3"
	compare  = "/compare/" + base + "..." + head
	checks   = "/commits/" + head + "/check-runs"
	statuses = "/commits/" + head + "/status"
	jobs     = "/actions/runs/42/attempts/2/jobs"
	// Assert the wire body, independently of the production constant.
	visibleReview = "Automated dependency-policy approval.\n\n<!-- dependabot-queue:automated-approval:v1 -->"
)

type fixture struct {
	routes                      map[string]any
	pr, comparison, commit      obj
	graphRepo, prDecision       obj
	opinion, rollup, check, job obj
	writes, reviewerRequests    atomic.Int32
	mergeStatus                 int
	delegatedRebase             bool
	commentAuthor               account
}

func newFixture() *fixture {
	repository := obj{"full_name": testRepo, "id": 154894457}
	bot := obj{"id": 49699333, "login": "dependabot[bot]", "type": "Bot"}
	f := &fixture{routes: make(map[string]any)}
	f.pr = obj{"number": 7, "state": "open", "draft": false, "user": bot, "commits": 1, "changed_files": 1,
		"mergeable": true, "mergeable_state": "clean", "created_at": "2026-01-05T06:07:08Z",
		"base": obj{"ref": "master", "sha": base, "repo": repository}, "head": obj{"ref": ref, "sha": head, "repo": repository}}
	f.comparison = obj{"status": "ahead", "ahead_by": 1, "behind_by": 0, "base_commit": obj{"sha": base}, "merge_base_commit": obj{"sha": base}}
	f.commit = obj{"sha": head, "parents": []obj{{"sha": base}}, "author": bot,
		"committer": obj{"id": 19864447, "login": "web-flow", "type": "User"},
		"commit":    obj{"message": "Bump module", "verification": obj{"verified": true, "reason": "valid", "signature": "sample", "payload": "sample"}}}
	f.routes["/pulls/7"] = f.pr
	f.routes["/git/ref/heads/master"] = obj{"ref": "refs/heads/master", "object": obj{"type": "commit", "sha": base}}
	f.routes[compare] = f.comparison
	f.routes["/pulls/7/commits"] = []obj{f.commit}
	f.setFile("go.mod", "module example.com/old\n", "module example.com/new\n")
	f.routes[statuses] = obj{"total_count": 0, "sha": head, "state": "pending", "statuses": []obj{}}
	check := func(id, app int, name string) obj {
		return obj{"id": id, "name": name, "app": obj{"id": app}, "check_suite": obj{"id": 4}, "head_sha": head,
			"status": "completed", "conclusion": "success", "details_url": fmt.Sprintf("https://github.com/%s/actions/runs/42/job/%d", testRepo, id)}
	}
	f.check = check(3, 15368, "build")
	f.routes[checks] = obj{"total_count": 3, "check_runs": []obj{f.check, check(5, 974774, "DCO"), check(6, 57789, "CodeQL")}}
	f.opinion = obj{"author": obj{"login": "review-user"}, "state": "APPROVED", "body": visibleReview, "commit": obj{"oid": head}}
	f.rollup = obj{"state": "SUCCESS"}
	f.prDecision = obj{"number": 7, "state": "OPEN", "isDraft": false, "isCrossRepository": false, "isInMergeQueue": false, "isMergeQueueEnabled": false,
		"baseRefName": "master", "baseRefOid": base, "headRefName": ref, "headRefOid": head, "mergeable": "MERGEABLE",
		"mergeStateStatus": "CLEAN", "viewerCanMergeAsAdmin": false, "reviewDecision": "APPROVED", "autoMergeRequest": nil, "reviews": obj{"totalCount": 4, "nodes": []obj{f.opinion}},
		"commits": obj{"nodes": []obj{{"commit": obj{"oid": head, "statusCheckRollup": f.rollup}}}}}
	f.graphRepo = obj{"databaseId": 154894457, "nameWithOwner": testRepo,
		"ref":         obj{"target": obj{"oid": base}},
		"pullRequest": f.prDecision}
	f.routes["/graphql"] = obj{"data": obj{"repository": f.graphRepo}}
	return f
}

func (f *fixture) setFile(name, before, after string) {
	for rev, content := range map[string]string{base: before, head: after} {
		sha := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(content), content))))
		e := obj{"path": name, "type": "blob", "mode": "100644", "size": len(content), "sha": sha}
		f.routes["/git/trees/"+rev] = obj{"sha": rev, "truncated": false, "tree": []obj{e}}
		f.routes["/git/blobs/"+sha] = obj{"sha": sha, "size": len(content), "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(content))}
		if rev == head {
			f.comparison["files"] = []obj{{"filename": name, "status": "modified", "sha": sha}}
		}
	}
}

func (f *fixture) needsReview() {
	f.pr["mergeable_state"] = "blocked"
	f.prDecision["mergeStateStatus"] = "BLOCKED"
	f.prDecision["reviewDecision"] = "REVIEW_REQUIRED"
	f.prDecision["reviews"] = obj{"totalCount": 0, "nodes": []obj{}}
}

func (f *fixture) diverged() {
	f.pr["mergeable_state"] = "behind"
	f.comparison["status"], f.comparison["behind_by"], f.comparison["merge_base_commit"] = "diverged", 2, obj{"sha": ancestor}
	f.commit["parents"] = []obj{{"sha": ancestor}}
	f.prDecision["mergeStateStatus"] = "BEHIND"
}

func (f *fixture) runnerOutage() {
	repo := obj{"id": 154894457, "full_name": testRepo}
	f.check["conclusion"], f.rollup["state"] = "failure", "FAILURE"
	f.routes["/actions/runs/42"] = obj{"id": 42, "check_suite_id": 4, "head_sha": head, "head_branch": ref, "status": "completed",
		"event": "pull_request", "conclusion": "failure", "run_attempt": 2, "repository": repo, "head_repository": repo}
	f.job = obj{"id": 3, "run_id": 42, "run_attempt": 2, "head_sha": head,
		"status": "completed", "conclusion": "failure", "runner_id": 0, "steps": []obj{}}
	f.routes[jobs] = obj{"total_count": 1, "jobs": []obj{f.job}}
	f.routes["/check-runs/3/annotations"] = []obj{{"annotation_level": "failure", "message": "The job was not acquired by Runner of type hosted even after multiple attempts."}}
}

func (f *fixture) client(t *testing.T, authenticated bool, names ...string) *Client {
	t.Helper()
	var installation source
	if authenticated {
		installation = func(context.Context) (string, error) { return "fixture-installation", nil }
	}
	reviewer := func(context.Context) (string, error) {
		f.reviewerRequests.Add(1)
		return "fixture-reviewer", nil
	}
	c := New(installation, reviewer, "review-user", map[string][]string{testRepo: names}, Policy{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		path := strings.TrimPrefix(req.URL.Path, "/repos/"+testRepo)
		wantAuth := ""
		if authenticated {
			wantAuth = "Bearer fixture-installation"
			if req.Method == "POST" && (path == "/pulls/7/reviews" || (f.delegatedRebase && path == "/issues/7/comments")) {
				wantAuth = "Bearer fixture-reviewer"
			}
		}
		if req.Header.Get("Authorization") != wantAuth {
			t.Error("request used the wrong credential")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "GET" || (path == "/graphql" && req.Method == "POST" && authenticated) {
			if path == "/graphql" {
				var q struct {
					Query     string
					Variables obj
				}
				if json.NewDecoder(req.Body).Decode(&q) != nil || !strings.HasPrefix(q.Query, "query ") ||
					!strings.Contains(q.Query, "autoMergeRequest { mergeMethod }") || !strings.Contains(q.Query, "reviews(author:$login, last:1)") || strings.Contains(q.Query, "states:") ||
					q.Variables["login"] != "review-user" || q.Variables["number"] != float64(7) {
					t.Error("expected a fresh query of the last unfiltered reviewer action")
				}
				if strings.Contains(q.Query, "branchProtectionRule") {
					http.Error(w, "not available to the installation", http.StatusForbidden)
					return
				}
			}
			data, ok := f.routes[path]
			if !ok {
				t.Errorf("unexpected fixture read: %s", path)
				w.WriteHeader(404)
				return
			}
			if code, ok := data.(int); ok {
				http.Error(w, "private fixture diagnostic", code)
				return
			}
			_ = json.NewEncoder(w).Encode(data)
			return
		}
		f.writes.Add(1)
		var want map[string]string
		var result any
		code := http.StatusOK
		switch req.Method + " " + path {
		case "POST /pulls/7/reviews":
			want = map[string]string{"event": "APPROVE", "commit_id": head, "body": visibleReview}
			result = obj{"id": 1, "user": obj{"login": "review-user"}, "state": "APPROVED", "commit_id": head, "body": visibleReview}
		case "PUT /pulls/7/merge":
			want = map[string]string{"merge_method": "squash", "sha": head}
			result = obj{"merged": true, "sha": base}
			if f.mergeStatus != 0 {
				code, result = f.mergeStatus, obj{"message": "private fixture diagnostic"}
			}
		case "POST /issues/7/comments":
			want = map[string]string{"body": "@dependabot rebase"}
			result, code = obj{"id": 10, "body": "@dependabot rebase", "user": f.commentAuthor}, 201
		case "POST /actions/runs/42/rerun-failed-jobs", "POST /actions/runs/17/rerun-failed-jobs":
			if req.ContentLength != 0 {
				t.Error("failed-jobs rerun must not include a payload")
			}
			code = 201
		default:
			t.Errorf("unexpected fixture mutation: %s %s", req.Method, path)
			w.WriteHeader(404)
			return
		}
		if want != nil {
			var got map[string]string
			if json.NewDecoder(req.Body).Decode(&got) != nil || !reflect.DeepEqual(want, got) {
				t.Error("incorrect mutation body or extra fields")
			}
		}
		w.WriteHeader(code)
		if result != nil {
			_ = json.NewEncoder(w).Encode(result)
		}
	}))
	c.api = server.URL
	t.Cleanup(server.Close)
	return c
}
