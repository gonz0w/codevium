-- SPDX-License-Identifier: BSD-3-Clause
-- M2 format 1: application verifies digests, typed JSON and cross-object authority.
CREATE TABLE store_meta (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 schema_version INTEGER NOT NULL CHECK(schema_version=1),
 authority_id TEXT NOT NULL, incarnation TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>=0),
 mode TEXT NOT NULL CHECK(mode IN ('recovering','active')),
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
 trust_epoch INTEGER NOT NULL CHECK(trust_epoch>0),
 logical_time INTEGER NOT NULL CHECK(logical_time>=0)
);
CREATE TABLE blobs (
 digest TEXT PRIMARY KEY CHECK(length(digest)=64),
 bytes BLOB NOT NULL CHECK(length(bytes)<=33554432)
);
CREATE TABLE policies (digest TEXT PRIMARY KEY CHECK(length(digest)=64), body BLOB NOT NULL);
CREATE TABLE principals (
 id TEXT PRIMARY KEY, class TEXT NOT NULL CHECK(class IN ('agent','runner','verifier','controller')),
 cert_sha256 TEXT NOT NULL UNIQUE CHECK(length(cert_sha256)=64),
 credential_epoch INTEGER NOT NULL CHECK(credential_epoch>0),
 revoked INTEGER NOT NULL CHECK(revoked IN (0,1)), not_after INTEGER NOT NULL,
 evidence_key BLOB, evidence_classes BLOB NOT NULL
);
CREATE TABLE objectives (
 id TEXT PRIMARY KEY, version INTEGER NOT NULL CHECK(version>0),
 state TEXT NOT NULL CHECK(state IN ('proposed','ready','running','validating','deploying','observing','reconciling','blocked','cancelling','complete','cancelled')),
 charter_digest TEXT NOT NULL REFERENCES policies(digest), accepted_revision TEXT REFERENCES revisions(id),
 budget_limit INTEGER NOT NULL CHECK(budget_limit>=0), budget_spent INTEGER NOT NULL CHECK(budget_spent>=0),
 budget_reserved INTEGER NOT NULL CHECK(budget_reserved>=0), deadline INTEGER NOT NULL, block_reason TEXT,
 CHECK(budget_spent+budget_reserved<=budget_limit)
);
CREATE TABLE changes (id TEXT PRIMARY KEY, objective_id TEXT NOT NULL REFERENCES objectives(id), intent TEXT NOT NULL);
CREATE TABLE trees (id TEXT PRIMARY KEY CHECK(length(id)=64), manifest BLOB NOT NULL);
CREATE TABLE tree_entries (
 tree_id TEXT NOT NULL REFERENCES trees(id), path TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('file','directory','symlink')), mode INTEGER NOT NULL,
 blob_digest TEXT REFERENCES blobs(digest), PRIMARY KEY(tree_id,path),
 CHECK((kind='directory' AND blob_digest IS NULL) OR (kind!='directory' AND blob_digest IS NOT NULL))
);
CREATE TABLE revisions (
 id TEXT PRIMARY KEY CHECK(length(id)=64), change_id TEXT NOT NULL REFERENCES changes(id),
 tree_id TEXT NOT NULL REFERENCES trees(id), parent_id TEXT REFERENCES revisions(id), dependencies BLOB NOT NULL
);
CREATE TABLE compositions (
 id TEXT PRIMARY KEY CHECK(length(id)=64), objective_id TEXT NOT NULL REFERENCES objectives(id),
 base_revision TEXT NOT NULL REFERENCES revisions(id), tree_id TEXT NOT NULL REFERENCES trees(id),
 members BLOB NOT NULL, full_validation INTEGER NOT NULL CHECK(full_validation IN (0,1))
);
CREATE TABLE tasks (
 id TEXT PRIMARY KEY, objective_id TEXT NOT NULL REFERENCES objectives(id), parent_id TEXT REFERENCES tasks(id),
 kind TEXT NOT NULL CHECK(kind IN ('agent','build','validate','reconcile','cleanup')),
 state TEXT NOT NULL CHECK(state IN ('ready','owned','waiting','blocked','complete','cancelled')),
 owner TEXT REFERENCES principals(id), owner_epoch INTEGER NOT NULL CHECK(owner_epoch>=0),
 version INTEGER NOT NULL CHECK(version>0), lease_deadline INTEGER NOT NULL,
 source_revision TEXT REFERENCES revisions(id), checkpoint_digest TEXT REFERENCES blobs(digest),
 fixture_digest TEXT, cancelled INTEGER NOT NULL CHECK(cancelled IN (0,1))
);
CREATE TABLE evidence (
 id TEXT PRIMARY KEY CHECK(length(id)=64), composition_id TEXT NOT NULL REFERENCES compositions(id),
 artifact_digest TEXT NOT NULL REFERENCES blobs(digest), issuer TEXT NOT NULL REFERENCES principals(id),
 issuer_epoch INTEGER NOT NULL, policy_epoch INTEGER NOT NULL, trust_epoch INTEGER NOT NULL,
 issued INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>issued),
 payload BLOB NOT NULL, signature BLOB NOT NULL
);
CREATE TABLE plans (
 id TEXT PRIMARY KEY CHECK(length(id)=64), objective_id TEXT NOT NULL REFERENCES objectives(id),
 desired BLOB NOT NULL, observations BLOB NOT NULL, capabilities BLOB NOT NULL,
 policy_epoch INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('proposed','accepted','superseded','complete','blocked'))
);
CREATE TABLE operations (
 id TEXT PRIMARY KEY, objective_id TEXT NOT NULL REFERENCES objectives(id), task_id TEXT REFERENCES tasks(id),
 plan_id TEXT NOT NULL REFERENCES plans(id), adapter_id TEXT NOT NULL, logical_id TEXT NOT NULL,
 action TEXT NOT NULL CHECK(action IN ('create','update','replace','delete','import','observe')),
 params_digest TEXT NOT NULL CHECK(length(params_digest)=64), params BLOB NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('intent','dispatched','unknown','observed','receipted','reconciled','blocked')),
 attempts INTEGER NOT NULL CHECK(attempts>=0), max_attempts INTEGER NOT NULL CHECK(max_attempts BETWEEN 1 AND 3),
 dispatch_incarnation TEXT, dispatch_epoch INTEGER, reserved_units INTEGER NOT NULL CHECK(reserved_units>=0),
 receipt BLOB, block_reason TEXT, CHECK(attempts<=max_attempts)
);
CREATE TABLE bindings (
 objective_id TEXT NOT NULL REFERENCES objectives(id), adapter_id TEXT NOT NULL, logical_id TEXT NOT NULL,
 provider_id TEXT, owner_tag TEXT NOT NULL, observed_generation INTEGER NOT NULL,
 ready INTEGER NOT NULL CHECK(ready IN (0,1)), observation BLOB NOT NULL,
 PRIMARY KEY(objective_id,adapter_id,logical_id)
);
CREATE TABLE requests (
 principal TEXT NOT NULL REFERENCES principals(id), objective_id TEXT NOT NULL REFERENCES objectives(id),
 request_id TEXT NOT NULL, body_digest TEXT NOT NULL CHECK(length(body_digest)=64),
 response BLOB NOT NULL, status INTEGER NOT NULL CHECK(status BETWEEN 200 AND 599),
 created INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>created),
 PRIMARY KEY(principal,objective_id,request_id)
);
CREATE TABLE events (
 sequence INTEGER PRIMARY KEY, objective_id TEXT REFERENCES objectives(id),
 kind TEXT NOT NULL, body BLOB NOT NULL, created INTEGER NOT NULL
);
PRAGMA user_version=1;

CREATE TRIGGER immutable_blob BEFORE UPDATE ON blobs BEGIN SELECT RAISE(ABORT,'immutable-blob'); END;
CREATE TRIGGER immutable_tree BEFORE UPDATE ON trees BEGIN SELECT RAISE(ABORT,'immutable-tree'); END;
CREATE TRIGGER immutable_entry BEFORE UPDATE ON tree_entries BEGIN SELECT RAISE(ABORT,'immutable-tree-entry'); END;
CREATE TRIGGER immutable_revision BEFORE UPDATE ON revisions BEGIN SELECT RAISE(ABORT,'immutable-revision'); END;
CREATE TRIGGER immutable_policy BEFORE UPDATE ON policies BEGIN SELECT RAISE(ABORT,'immutable-policy'); END;
CREATE TRIGGER immutable_composition BEFORE UPDATE ON compositions BEGIN SELECT RAISE(ABORT,'immutable-composition'); END;
CREATE TRIGGER immutable_evidence BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'immutable-evidence'); END;

CREATE TABLE uploads (
 principal TEXT NOT NULL REFERENCES principals(id), objective_id TEXT NOT NULL REFERENCES objectives(id),
 blob_id TEXT NOT NULL CHECK(length(blob_id)=64), total_bytes INTEGER NOT NULL CHECK(total_bytes BETWEEN 1 AND 33554432),
 received_bytes INTEGER NOT NULL CHECK(received_bytes>=0 AND received_bytes<=total_bytes), expires INTEGER NOT NULL,
 PRIMARY KEY(principal,objective_id,blob_id)
);
CREATE TABLE upload_chunks (
 principal TEXT NOT NULL, objective_id TEXT NOT NULL, blob_id TEXT NOT NULL,
 offset INTEGER NOT NULL CHECK(offset>=0), bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 32768),
 PRIMARY KEY(principal,objective_id,blob_id,offset),
 FOREIGN KEY(principal,objective_id,blob_id) REFERENCES uploads(principal,objective_id,blob_id)
);
