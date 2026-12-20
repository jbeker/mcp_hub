-- Optional text the user adds to a server's MCP instructions. A connector
-- group's `initialize` result lists each member server's own instructions
-- followed by this text. NULL (or empty) adds nothing.
ALTER TABLE user_server_instances ADD COLUMN custom_instructions TEXT;
