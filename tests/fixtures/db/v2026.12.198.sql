CREATE TABLE action_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          action_id INTEGER NOT NULL,
                          event TEXT NOT NULL,
                          actor TEXT,
                          at TEXT NOT NULL,
                          risk_score INTEGER,
                          details TEXT);
CREATE TABLE actions
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT,
                          cluster TEXT,
                          node TEXT,
                          command TEXT,
                          reason TEXT,
                          status TEXT,
                          created_at TEXT,
                          executed_at TEXT,
                          output TEXT,
                          executed_by TEXT,
                          mode TEXT NOT NULL DEFAULT 'dry_run',
                          dry_run_output TEXT,
                          risk_score INTEGER DEFAULT 0,
                          risk_reasons TEXT,
                          raw_line TEXT);
CREATE TABLE active_sessions
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          session_uuid TEXT NOT NULL UNIQUE,
                          username TEXT NOT NULL,
                          role TEXT DEFAULT 'viewer',
                          ip TEXT DEFAULT '',
                          user_agent TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          last_seen TEXT DEFAULT (datetime('now')));
CREATE TABLE aegis_alerts
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL,
                          ts TEXT NOT NULL,
                          sid INTEGER, gid INTEGER, rev INTEGER,
                          signature TEXT DEFAULT '',
                          category TEXT DEFAULT '',
                          severity INTEGER,
                          src_ip TEXT DEFAULT '', src_port INTEGER,
                          dest_ip TEXT DEFAULT '', dest_port INTEGER,
                          proto TEXT DEFAULT '', app_proto TEXT DEFAULT '',
                          flow_id INTEGER,
                          src_mac TEXT DEFAULT '', dest_mac TEXT DEFAULT '',
                          suppressed INTEGER DEFAULT 0,
                          data TEXT DEFAULT '{}');
CREATE TABLE aegis_block_offers
                         (token_hash TEXT PRIMARY KEY, ip TEXT NOT NULL, reason TEXT DEFAULT '',
                          sid INTEGER, created_at TEXT, expires_at TEXT,
                          used_at TEXT, result TEXT DEFAULT '',
                          alert_id INTEGER, host TEXT DEFAULT '', analyzed_at TEXT);
CREATE TABLE aegis_block_settings
                         (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE aegis_blocks
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          ip TEXT NOT NULL, created_at TEXT, until TEXT,
                          source TEXT DEFAULT '', reason TEXT DEFAULT '', sid INTEGER,
                          created_by TEXT DEFAULT '', ok INTEGER DEFAULT 0, error TEXT DEFAULT '',
                          removed_at TEXT, removed_by TEXT DEFAULT '', target TEXT DEFAULT 'router');
CREATE TABLE aegis_commands
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL, cmd TEXT NOT NULL,
                          status TEXT NOT NULL DEFAULT 'pending',
                          created_by TEXT DEFAULT '', created_at TEXT,
                          sent_at TEXT, done_at TEXT, output TEXT DEFAULT '');
CREATE TABLE aegis_devices
                         (host TEXT NOT NULL, ip TEXT NOT NULL,
                          mac TEXT DEFAULT '',
                          first_seen TEXT, last_seen TEXT,
                          PRIMARY KEY (host, ip));
CREATE TABLE aegis_names
                         (host TEXT NOT NULL, day TEXT NOT NULL, kind TEXT NOT NULL,
                          ip TEXT NOT NULL, name TEXT NOT NULL,
                          n INTEGER DEFAULT 0, last_seen TEXT,
                          PRIMARY KEY (host, day, kind, ip, name));
CREATE TABLE aegis_samples
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL,
                          ts TEXT NOT NULL,
                          data TEXT NOT NULL);
CREATE TABLE aegis_sensors
                         (host TEXT PRIMARY KEY,
                          version TEXT DEFAULT '',
                          status TEXT DEFAULT '{}',
                          ports TEXT DEFAULT '{}',
                          suricata TEXT DEFAULT '{}',
                          hw TEXT DEFAULT '{}',
                          first_seen TEXT,
                          last_seen TEXT,
                          trusted INTEGER NOT NULL DEFAULT 1);
CREATE TABLE aegis_suppress
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          sid INTEGER NOT NULL,
                          ip TEXT NOT NULL DEFAULT '',
                          note TEXT DEFAULT '',
                          created_by TEXT DEFAULT '',
                          created_at TEXT);
CREATE TABLE aegis_traffic
                         (host TEXT NOT NULL, day TEXT NOT NULL, ip TEXT NOT NULL,
                          peer TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 0,
                          proto TEXT NOT NULL DEFAULT '', app TEXT NOT NULL DEFAULT '',
                          bytes_out INTEGER DEFAULT 0, bytes_in INTEGER DEFAULT 0,
                          flows INTEGER DEFAULT 0, last_seen TEXT,
                          PRIMARY KEY (host, day, ip, peer, port, proto, app));
CREATE TABLE agent_config_queue
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT NOT NULL,
                          config_json TEXT NOT NULL,
                          created_at TEXT DEFAULT (datetime('now')),
                          delivered_at TEXT DEFAULT NULL);
CREATE TABLE agent_late_criticals
                         (host TEXT NOT NULL, key TEXT NOT NULL, target TEXT NOT NULL, message TEXT NOT NULL, plugin TEXT, proxy TEXT,
                          signed_at INTEGER NOT NULL, came_at INTEGER NOT NULL, done_at INTEGER, told INTEGER DEFAULT 0,
                          PRIMARY KEY (host, key, target, message));
CREATE TABLE agent_proposals
                         (host TEXT NOT NULL, id TEXT NOT NULL, kind TEXT, trigger TEXT, steps TEXT,
                          status TEXT NOT NULL DEFAULT 'pending', created_at TEXT, decided_by TEXT, decided_at TEXT,
                          result TEXT, PRIMARY KEY (host, id));
CREATE TABLE agent_relay_nonces
                         (host TEXT NOT NULL, nonce TEXT NOT NULL, until INTEGER NOT NULL, PRIMARY KEY (host, nonce));
CREATE TABLE agent_thresholds
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT NOT NULL,
                          metric_pattern TEXT NOT NULL,
                          above REAL DEFAULT NULL,
                          below REAL DEFAULT NULL,
                          channel TEXT DEFAULT 'agent',
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE agents
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT UNIQUE,
                          token TEXT,
                          registered_at TEXT,
                          last_seen TEXT,
                          status TEXT,
                          ignore_offline INTEGER DEFAULT 0, newest_signed INTEGER DEFAULT 0, via_proxy TEXT, offline_waits TEXT, token_issued INTEGER DEFAULT 0, approved INTEGER DEFAULT 1, token_prev TEXT, token_prev_until TEXT, token_rotated_at TEXT, notes TEXT DEFAULT '', category TEXT, ip_addresses TEXT DEFAULT '[]', agent_group TEXT DEFAULT NULL, maintenance_until TEXT DEFAULT NULL, stopped_at TEXT DEFAULT NULL, stop_reason TEXT DEFAULT NULL, agent_version TEXT DEFAULT NULL, last_data_lag_ms INTEGER DEFAULT NULL, labels TEXT DEFAULT '{}', heartbeat_timeout INTEGER DEFAULT NULL, privilege TEXT DEFAULT NULL, os_name TEXT DEFAULT NULL, os_id TEXT DEFAULT NULL);
CREATE TABLE ai_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          kind TEXT NOT NULL,          -- autofix|diagnose|escalation|analysis|...
                          model TEXT DEFAULT '',
                          problem_key TEXT DEFAULT '',
                          host TEXT DEFAULT '',
                          prompt TEXT DEFAULT '',
                          response TEXT DEFAULT '',
                          outcome TEXT DEFAULT '',     -- what came of it
                          executed INTEGER DEFAULT 0,  -- was there an intervention?
                          suspicious INTEGER DEFAULT 0,-- 516: unknown entities in the answer
                          username TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE ai_feedback
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          kind TEXT NOT NULL,            -- autofix|analysis|diagnose|digest|other
                          rating TEXT NOT NULL,          -- up|down|rejected|applied
                          problem_key TEXT DEFAULT '',
                          plugin_name TEXT DEFAULT '',
                          host TEXT DEFAULT '',
                          suggestion TEXT DEFAULT '',    -- what the AI proposed (command/conclusion)
                          suggestion_hash TEXT DEFAULT '',
                          reason TEXT DEFAULT '',        -- why the user rejected it
                          username TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE ai_sessions
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL,
                          username TEXT DEFAULT '',
                          tool TEXT DEFAULT '',
                          category TEXT DEFAULT '',   -- cli|runtime|mcp|api
                          model TEXT DEFAULT '',
                          pid INTEGER,
                          cwd TEXT DEFAULT '',
                          cmdline TEXT DEFAULT '',
                          remote TEXT DEFAULT '',     -- u category=api cil spojeni
                          started_at TEXT,
                          first_seen TEXT,
                          last_seen TEXT,
                          ended_at TEXT,
                          is_active INTEGER DEFAULT 1);
CREATE TABLE allowed_commands
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          pattern TEXT NOT NULL,
                          description TEXT DEFAULT '',
                          auto_execute INTEGER DEFAULT 0,
                          risk_max INTEGER DEFAULT 30,
                          note TEXT DEFAULT '',
                          created_at TEXT);
CREATE TABLE api_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          ts TEXT NOT NULL,
                          method TEXT DEFAULT '',
                          path TEXT DEFAULT '',
                          status INTEGER,
                          ip TEXT DEFAULT '',
                          username TEXT DEFAULT '',
                          key_ref TEXT DEFAULT '',
                          user_agent TEXT DEFAULT '',
                          ms INTEGER DEFAULT 0);
CREATE TABLE api_keys
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          key_hash TEXT NOT NULL UNIQUE,
                          scope TEXT DEFAULT 'read',
                          expires_at TEXT DEFAULT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          last_used TEXT DEFAULT NULL, hosts TEXT DEFAULT '[]', messages INTEGER DEFAULT 0);
CREATE TABLE auto_remediation_log
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          command TEXT NOT NULL,
                          host TEXT,
                          attempted_at TEXT DEFAULT (datetime('now')),
                          success INTEGER DEFAULT 0,
                          output TEXT);
CREATE TABLE autonomy_log
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          ts TEXT NOT NULL, kind TEXT, host TEXT, action TEXT,
                          success INTEGER, detail TEXT, trigger_key TEXT);
CREATE TABLE closed_events (key TEXT NOT NULL, ident TEXT NOT NULL, closed_at TEXT NOT NULL, PRIMARY KEY (key, ident));
CREATE TABLE cluster_host
                         (host TEXT PRIMARY KEY, data TEXT, updated_at TEXT);
CREATE TABLE comment_templates
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          text TEXT NOT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE config_history
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          timestamp TEXT DEFAULT (datetime('now')),
                          content TEXT NOT NULL,
                          content_hash TEXT NOT NULL);
CREATE TABLE custom_patterns
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          plugin TEXT NOT NULL,
                          pattern TEXT NOT NULL,
                          channel TEXT DEFAULT 'agent',
                          enabled INTEGER DEFAULT 1,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE false_positive_patterns
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          plugin_name TEXT NOT NULL,
                          host_pattern TEXT NOT NULL DEFAULT '*',
                          msg_pattern TEXT NOT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          hit_count INTEGER DEFAULT 0);
CREATE TABLE fix_attempts
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          host TEXT DEFAULT '',
                          plugin_name TEXT DEFAULT '',
                          command TEXT DEFAULT '',
                          applied_by TEXT DEFAULT '',
                          applied_at TEXT DEFAULT (datetime('now')),
                          verify_after TEXT NOT NULL,
                          status TEXT DEFAULT 'pending',   -- pending|worked|failed|uncertain
                          verdict_detail TEXT DEFAULT '',
                          verified_at TEXT DEFAULT '');
CREATE TABLE health_snapshots
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          timestamp TEXT DEFAULT (datetime('now')),
                          score INTEGER NOT NULL,
                          issues_count INTEGER DEFAULT 0,
                          agents_online INTEGER DEFAULT 0,
                          agents_total INTEGER DEFAULT 0);
CREATE TABLE hw_daily
                         (host TEXT NOT NULL, metric TEXT NOT NULL, day TEXT NOT NULL,
                          vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL,
                          PRIMARY KEY (host, metric, day));
CREATE TABLE ignored_issues
                         (key TEXT PRIMARY KEY,
                          reason TEXT DEFAULT '',
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')), last_hit TEXT, hits INTEGER DEFAULT 0, last_line TEXT DEFAULT '', severity TEXT DEFAULT '', parts TEXT);
CREATE TABLE infra_jokes
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          joke TEXT NOT NULL,
                          source TEXT DEFAULT 'manual',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE issue_comments
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          author TEXT NOT NULL,
                          text TEXT NOT NULL,
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE issue_history
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          key TEXT NOT NULL,
                          channel_type TEXT,
                          host TEXT,
                          plugin_name TEXT,
                          last_line TEXT,
                          first_seen TEXT,
                          last_seen TEXT,
                          resolved_at TEXT NOT NULL, resolve_reason TEXT DEFAULT '', resolved_by TEXT DEFAULT '');
CREATE TABLE issue_tags
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          tag TEXT NOT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE issue_user_order
                         (username TEXT NOT NULL,
                          channel TEXT NOT NULL,
                          issue_key TEXT NOT NULL,
                          position INTEGER NOT NULL,
                          PRIMARY KEY (username, channel, issue_key));
CREATE TABLE kv_settings
                         (key TEXT PRIMARY KEY,
                          value TEXT NOT NULL,
                          updated_at TEXT DEFAULT (datetime('now')));
CREATE TABLE local_users
                         (username TEXT PRIMARY KEY,
                          password_hash TEXT NOT NULL,
                          enabled INTEGER NOT NULL DEFAULT 1,
                          created_at TEXT, created_by TEXT,
                          password_changed_at TEXT, last_login TEXT, note TEXT);
CREATE TABLE metric_daily
                         (category TEXT NOT NULL, metric TEXT NOT NULL, day TEXT NOT NULL,
                          vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL,
                          PRIMARY KEY (category, metric, day));
CREATE TABLE notify_digest
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          username TEXT NOT NULL,
                          ts TEXT DEFAULT (datetime('now')),
                          plugin TEXT DEFAULT '',
                          title TEXT DEFAULT '',
                          body TEXT DEFAULT '', finding TEXT DEFAULT '', host TEXT DEFAULT '');
CREATE TABLE overwatch_nodes
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          cluster TEXT NOT NULL DEFAULT '',
                          node TEXT NOT NULL DEFAULT '',
                          state TEXT DEFAULT '',
                          reason TEXT DEFAULT '',
                          unreachable INTEGER DEFAULT 0,
                          healthy INTEGER DEFAULT 1,
                          reported_by TEXT DEFAULT '',
                          first_seen TEXT,
                          last_seen TEXT, ignored INTEGER DEFAULT 0);
CREATE TABLE people_messages
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          talk INTEGER NOT NULL,
                          author TEXT NOT NULL,
                          text TEXT NOT NULL,
                          created_at TEXT DEFAULT (datetime('now')),
                          deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE people_reads
                         (username TEXT NOT NULL,
                          talk TEXT NOT NULL,           -- channel | number | f:<key of a finding>
                          read_id INTEGER NOT NULL,
                          PRIMARY KEY (username, talk)) WITHOUT ROWID;
CREATE TABLE people_talks
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          person_a TEXT NOT NULL,
                          person_b TEXT NOT NULL,
                          created_at TEXT DEFAULT (datetime('now')),
                          UNIQUE (person_a, person_b));
CREATE TABLE problems
                         (key TEXT PRIMARY KEY,
                          status TEXT,
                          channel_type TEXT,
                          last_seen TEXT,
                          missing_count INTEGER,
                          details TEXT,
                          snoozed_until TEXT DEFAULT NULL, plugin_name TEXT DEFAULT NULL, host TEXT DEFAULT NULL, last_line TEXT DEFAULT NULL, occurrence_count INTEGER DEFAULT 1, first_seen TEXT DEFAULT NULL, severity TEXT DEFAULT NULL, acknowledged_by TEXT DEFAULT NULL, acknowledged_at TEXT DEFAULT NULL, label_color TEXT DEFAULT NULL, cleared_at TEXT DEFAULT NULL, merged_into TEXT DEFAULT NULL, assigned_to TEXT DEFAULT NULL, depends_on TEXT DEFAULT '[]');
CREATE TABLE prompt_library
                         (name TEXT PRIMARY KEY,
                          template TEXT NOT NULL,
                          updated_by TEXT DEFAULT '',
                          updated_at TEXT DEFAULT (datetime('now')));
CREATE TABLE root_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          server TEXT, ip TEXT, connected_at TEXT,
                          disconnected_at TEXT, is_active INTEGER, origin TEXT, tty TEXT, auth_method TEXT, key_type TEXT, key_fp TEXT, key_owner TEXT, key_account TEXT, logins INTEGER, last_seen TEXT);
CREATE TABLE root_login_hosts (host TEXT PRIMARY KEY, since REAL);
CREATE TABLE root_login_known (ip TEXT, who TEXT, host TEXT, since REAL, rejected INTEGER DEFAULT 0, PRIMARY KEY (ip, who));
CREATE TABLE runbooks
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          issue_type TEXT NOT NULL UNIQUE,
                          plugin TEXT DEFAULT '',
                          channel TEXT DEFAULT '',
                          content TEXT NOT NULL,
                          created_by TEXT DEFAULT 'AI',
                          updated_at TEXT DEFAULT (datetime('now')));
CREATE TABLE sentinel_errors
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          timestamp TEXT DEFAULT (datetime('now')),
                          source TEXT NOT NULL,
                          level TEXT DEFAULT 'ERROR',
                          message TEXT NOT NULL,
                          traceback TEXT DEFAULT NULL);
CREATE TABLE snooze_rules
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          channels TEXT DEFAULT '*',
                          start_hour INTEGER NOT NULL,
                          end_hour INTEGER NOT NULL,
                          days TEXT DEFAULT '*',
                          hosts TEXT DEFAULT NULL,
                          enabled INTEGER DEFAULT 1,
                          created_at TEXT);
CREATE TABLE ssh_execute_log
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT NOT NULL,
                          command TEXT NOT NULL,
                          actor TEXT DEFAULT '',
                          executed_at TEXT DEFAULT (datetime('now')),
                          success INTEGER DEFAULT 0,
                          output TEXT DEFAULT '');
CREATE TABLE suppress_rules
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host_pattern TEXT NOT NULL,
                          plugin_pattern TEXT NOT NULL,
                          reason TEXT DEFAULT '',
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          expires_at TEXT DEFAULT NULL);
CREATE TABLE task_queue
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          priority INTEGER DEFAULT 1,
                          payload TEXT,
                          status TEXT DEFAULT 'pending',
                          created_at TEXT,
                          processed_at TEXT,
                          worker_id TEXT);
CREATE TABLE telemetry
                         (id INTEGER PRIMARY KEY, 
                          timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                          category TEXT, 
                          metric TEXT, 
                          value REAL);
CREATE TABLE user_audit
                         (username TEXT PRIMARY KEY,
                          auth_source TEXT DEFAULT 'local',
                          first_seen TEXT,
                          last_login TEXT,
                          last_ip TEXT DEFAULT '',
                          login_count INTEGER DEFAULT 0,
                          online_seconds INTEGER DEFAULT 0);
CREATE TABLE user_notify
                         (username TEXT PRIMARY KEY,
                          role TEXT DEFAULT '',
                          settings TEXT NOT NULL DEFAULT '{}',
                          ha_token_enc TEXT DEFAULT '',
                          updated_at TEXT DEFAULT (datetime('now')),
                          secrets_enc TEXT DEFAULT '');
CREATE TABLE user_perms
                         (username TEXT PRIMARY KEY COLLATE NOCASE,
                          perms TEXT NOT NULL DEFAULT '[]',
                          scope TEXT NOT NULL DEFAULT '[]',
                          updated_at TEXT, updated_by TEXT, applies INTEGER NOT NULL DEFAULT 0);
CREATE TABLE user_phones
                         (id TEXT PRIMARY KEY,
                          username TEXT NOT NULL,
                          name TEXT DEFAULT '',
                          public_key TEXT NOT NULL,
                          state TEXT NOT NULL,         -- active|removing
                          created REAL);
CREATE TABLE user_roles
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          username TEXT UNIQUE NOT NULL,
                          role TEXT NOT NULL,
                          updated_at TEXT DEFAULT (datetime('now')));
CREATE TABLE user_totp
                         (username TEXT PRIMARY KEY,
                          totp_secret TEXT NOT NULL,
                          enabled INTEGER DEFAULT 0,
                          created_at TEXT DEFAULT (datetime('now')), last_step INTEGER DEFAULT 0);
CREATE TABLE webhook_deliveries
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          url TEXT NOT NULL,
                          event TEXT DEFAULT '',
                          status_code INTEGER,
                          ok INTEGER DEFAULT 0,
                          latency_ms INTEGER,
                          error TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE wiki_pages
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          slug TEXT UNIQUE NOT NULL,
                          title TEXT NOT NULL,
                          content TEXT DEFAULT '',
                          updated_at TEXT DEFAULT (datetime('now')),
                          updated_by TEXT DEFAULT '');
CREATE INDEX idx_action_audit_action ON action_audit(action_id, at);
CREATE INDEX idx_actions_status ON actions(status);
CREATE INDEX idx_aegis_alerts_counts ON aegis_alerts(ts, suppressed, severity);
CREATE INDEX idx_aegis_alerts_dst ON aegis_alerts(dest_ip);
CREATE INDEX idx_aegis_alerts_sid ON aegis_alerts(sid, ts);
CREATE INDEX idx_aegis_alerts_src ON aegis_alerts(src_ip);
CREATE INDEX idx_aegis_alerts_ts ON aegis_alerts(ts);
CREATE INDEX idx_aegis_blocks_ip ON aegis_blocks(ip);
CREATE INDEX idx_aegis_names_name ON aegis_names(name);
CREATE INDEX idx_aegis_offers_ip ON aegis_block_offers(ip, created_at);
CREATE INDEX idx_aegis_samples_ts ON aegis_samples(host, ts);
CREATE UNIQUE INDEX idx_aegis_suppress ON aegis_suppress(sid, ip);
CREATE INDEX idx_aegis_traffic_peer ON aegis_traffic(peer);
CREATE INDEX idx_agent_cfg_host ON agent_config_queue(hostname, delivered_at);
CREATE INDEX idx_agent_thresh_host ON agent_thresholds(hostname);
CREATE INDEX idx_ai_audit_key ON ai_audit(problem_key);
CREATE INDEX idx_ai_audit_kind ON ai_audit(kind, created_at);
CREATE INDEX idx_ai_feedback_hash ON ai_feedback(suggestion_hash);
CREATE INDEX idx_ai_feedback_kind ON ai_feedback(kind, created_at);
CREATE UNIQUE INDEX idx_ai_sessions_ident ON ai_sessions(host, pid, started_at);
CREATE INDEX idx_ai_sessions_seen ON ai_sessions(is_active, last_seen);
CREATE INDEX idx_api_audit_ip ON api_audit(ip, ts);
CREATE INDEX idx_api_audit_stav ON api_audit(status, ts);
CREATE INDEX idx_api_audit_ts ON api_audit(ts);
CREATE INDEX idx_api_keys_hash ON api_keys(key_hash);
CREATE INDEX idx_autorem_key ON auto_remediation_log(problem_key);
CREATE INDEX idx_fix_attempts_key ON fix_attempts(problem_key);
CREATE INDEX idx_fix_attempts_status ON fix_attempts(status, verify_after);
CREATE INDEX idx_fp_plugin ON false_positive_patterns(plugin_name);
CREATE INDEX idx_health_snap_ts ON health_snapshots(timestamp);
CREATE INDEX idx_issue_comments_key ON issue_comments(problem_key);
CREATE INDEX idx_issue_history_channel ON issue_history(channel_type);
CREATE INDEX idx_issue_history_host ON issue_history(host);
CREATE INDEX idx_issue_history_resolved ON issue_history(resolved_at);
CREATE INDEX idx_issue_tags_key ON issue_tags(problem_key);
CREATE INDEX idx_issue_tags_tag ON issue_tags(tag);
CREATE INDEX idx_notify_digest_user ON notify_digest(username);
CREATE UNIQUE INDEX idx_overwatch_nodes_ident ON overwatch_nodes(cluster, node);
CREATE INDEX idx_overwatch_nodes_seen ON overwatch_nodes(last_seen);
CREATE INDEX idx_overwatch_nodes_zdravi ON overwatch_nodes(cluster, healthy);
CREATE INDEX idx_people_messages ON people_messages(talk, id);
CREATE INDEX idx_problems_channel ON problems(channel_type);
CREATE INDEX idx_problems_host ON problems(host);
CREATE INDEX idx_problems_last_seen ON problems(last_seen);
CREATE INDEX idx_problems_plugin ON problems(plugin_name);
CREATE INDEX idx_relay_nonces_until ON agent_relay_nonces(until);
CREATE INDEX idx_root_audit_server ON root_audit(server, is_active);
CREATE INDEX idx_sentinel_errors_ts ON sentinel_errors(timestamp);
CREATE INDEX idx_sessions_uuid ON active_sessions(session_uuid);
CREATE INDEX idx_ssh_log_host ON ssh_execute_log(hostname, executed_at);
CREATE INDEX idx_telemetry_cat_metric_ts ON telemetry(category, metric, timestamp);
CREATE INDEX idx_telemetry_metric ON telemetry(metric, timestamp);
CREATE INDEX idx_user_audit_last ON user_audit(last_login);
