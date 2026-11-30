# Configuration storage

The plugin supports storing collected network device
configurations and normalized audit data in NetBox.

## Security

- Use HTTPS with verified TLS certificates.
- Restrict access to configuration snapshots and backups.
- Treat raw configurations as sensitive information.
- Never commit production configurations or credentials.
- Use dedicated API credentials with appropriate permissions.

Raw configuration storage is not encrypted by the application.
Protect the database and its backups accordingly.
