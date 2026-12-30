CREATE TABLE device_access_limits (
    node_id BLOB PRIMARY KEY NOT NULL,
    network_id BLOB NOT NULL,
    grant_ids TEXT NOT NULL CHECK(length(grant_ids) BETWEEN 2 AND 8961),
    FOREIGN KEY(network_id,node_id) REFERENCES nodes(network_id,id) ON DELETE CASCADE
);

CREATE INDEX device_access_network ON device_access_limits(network_id,node_id);

CREATE TABLE restricted_invitations (
    token_id BLOB PRIMARY KEY NOT NULL REFERENCES enrollment_tokens(id) ON DELETE CASCADE
);
