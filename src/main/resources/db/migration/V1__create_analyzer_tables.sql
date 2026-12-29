CREATE TABLE imports (
                         id uuid PRIMARY KEY,
                         fingerprint char(64) NOT NULL UNIQUE,
                         filename text NOT NULL,
                         source_format text NOT NULL CHECK (source_format IN ('LINUX_AUTH', 'WINDOWS_XML')),
                         source_year integer,
                         source_zone text,
                         status text NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED')),
                         payload bytea,
                         accepted_count integer NOT NULL DEFAULT 0,
                         ignored_count integer NOT NULL DEFAULT 0,
                         malformed_count integer NOT NULL DEFAULT 0,
                         error_summary text,
                         created_at timestamptz NOT NULL DEFAULT now(),
                         finished_at timestamptz
);

CREATE TABLE security_events (
                                 import_id uuid NOT NULL REFERENCES imports(id),
                                 position integer NOT NULL CHECK (position > 0),
                                 occurred_at timestamptz NOT NULL,
                                 host text NOT NULL,
                                 source_ip inet,
                                 account text NOT NULL,
                                 actor text,
                                 service text NOT NULL,
                                 kind text NOT NULL,
                                 credential_signal boolean NOT NULL,
                                 windows_event_id integer,
                                 source_record_id text,
                                 windows_logon_type integer,
                                 PRIMARY KEY (import_id, position)
);

CREATE TABLE alerts (
                        id uuid PRIMARY KEY,
                        import_id uuid NOT NULL REFERENCES imports(id),
                        trigger_position integer NOT NULL,
                        rule text NOT NULL,
                        severity text NOT NULL,
                        attack_technique text NOT NULL,
                        triggered_at timestamptz NOT NULL,
                        threshold integer NOT NULL,
                        window_seconds integer NOT NULL,
                        UNIQUE (id, import_id),
                        UNIQUE (import_id, rule, trigger_position),
                        FOREIGN KEY (import_id, trigger_position) REFERENCES security_events(import_id, position)
);

CREATE TABLE alert_events (
                              alert_id uuid NOT NULL,
                              import_id uuid NOT NULL,
                              event_position integer NOT NULL,
                              PRIMARY KEY (alert_id, event_position),
                              FOREIGN KEY (alert_id, import_id) REFERENCES alerts(id, import_id),
                              FOREIGN KEY (import_id, event_position) REFERENCES security_events(import_id, position)
);

CREATE INDEX alerts_time_idx ON alerts (triggered_at DESC, id);