#!/usr/bin/env bash

# ============================================
# Daygle Mail Archiver - Backup & Restore
# ============================================
# This script provides backup and restore functionality for the entire
# Daygle Mail Archiver system, including both the PostgreSQL database
# and the configuration file (daygle_mail_archiver.conf with encryption keys).
#
# Usage:
#   ./backup_restore.sh backup
#   ./backup_restore.sh restore <backup_file.tar.gz>
#   ./backup_restore.sh list
#   ./backup_restore.sh delete <backup_file.tar.gz>
#
# Backups are stored in ./backups/ directory by default.
# ============================================

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$SCRIPT_DIR"
BACKUP_DIR="${ROOT_DIR}/backups"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# Function to print colored messages
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Function to check if Docker Compose is available
check_docker_compose() {
    if command -v docker-compose &> /dev/null; then
        DOCKER_COMPOSE="docker-compose"
    elif docker compose version &> /dev/null; then
        DOCKER_COMPOSE="docker compose"
    else
        log_error "Docker Compose is not installed or not available"
        exit 1
    fi
}

# Function to check if containers are running
check_containers() {
    cd "$ROOT_DIR"
    if ! grep -q "daygle-mail-archiver-database" <<< "$($DOCKER_COMPOSE ps)"; then
        log_error "Daygle Mail Archiver containers are not running"
        log_info "Please start the system with: $DOCKER_COMPOSE up -d"
        exit 1
    fi
}

# Print one option from the [database] section of an INI file
read_db_option() {
    awk -v wanted="$2" '
        /^\[/ { in_section = ($0 ~ /^\[database\]/); next }
        in_section && match($0, /=/) {
            key = substr($0, 1, RSTART - 1)
            value = substr($0, RSTART + 1)   # the value itself may contain "="
            gsub(/^[ \t]+|[ \t\r]+$/, "", key)
            gsub(/^[ \t]+|[ \t\r]+$/, "", value)
            if (key == wanted) { print value; exit }
        }
    ' "$1"
}

# Function to load the database settings from a configuration file
load_config() {
    local conf_file="${1:-$ROOT_DIR/daygle_mail_archiver.conf}"
    if [ ! -f "$conf_file" ]; then
        log_error "No configuration file found (daygle_mail_archiver.conf)"
        log_info "Please create daygle_mail_archiver.conf file from daygle_mail_archiver.conf.example"
        exit 1
    fi

    log_info "Loading configuration from $(basename "$conf_file")..."
    DB_NAME=$(read_db_option "$conf_file" name)
    DB_USER=$(read_db_option "$conf_file" user)
    if [ -z "$DB_NAME" ] || [ -z "$DB_USER" ]; then
        log_error "Required database configuration not found"
        log_info "Please ensure your daygle_mail_archiver.conf file contains: name and user in [database] section"
        exit 1
    fi
}

# Function to create backup
backup() {
    log_info "Starting backup process..."
    
    # Ask user for backup location
    echo ""
    log_info "Where would you like to save the backup?"
    log_info "Default location: $BACKUP_DIR"
    echo ""
    echo "Enter backup directory path (or press Enter for default):"
    read -r custom_location
    echo ""
    
    if [ -n "$custom_location" ]; then
        # Expand tilde at start of path (e.g., ~/backups -> /home/user/backups)
        custom_location="${custom_location/#\~/$HOME}"
        
        # Check if directory exists or can be created
        if [ ! -d "$custom_location" ]; then
            log_warning "Directory does not exist: $custom_location"
            read -p "Create this directory? (yes/no): " -r confirm
            echo ""
            
            if [[ ! $confirm =~ ^[Yy][Ee][Ss]$ ]]; then
                log_info "Backup cancelled"
                exit 0
            fi
            
            if ! mkdir -p "$custom_location"; then
                log_error "Failed to create directory: $custom_location"
                exit 1
            fi
            log_success "Created directory: $custom_location"
        fi
        
        # Use custom location
        BACKUP_DIR="$custom_location"
        log_success "Backup will be saved to: $BACKUP_DIR"
    else
        log_info "Using default backup location: $BACKUP_DIR"
    fi
    
    # Create backup directory if it doesn't exist
    mkdir -p "$BACKUP_DIR"
    
    # Create temporary directory for this backup
    TEMP_BACKUP_DIR=$(mktemp -d)
    trap 'rm -rf "$TEMP_BACKUP_DIR"' EXIT
    
    log_info "Creating database backup..."
    
    # Dump PostgreSQL database
    cd "$ROOT_DIR"
    # Capture stderr separately to allow both proper error handling and error messages
    if ! backup_output=$({ $DOCKER_COMPOSE exec -T db pg_dump -U "$DB_USER" -d "$DB_NAME" > "$TEMP_BACKUP_DIR/database.sql"; } 2>&1); then
        log_error "Database backup failed. Error output:"
        echo "$backup_output" >&2
        log_error ""
        log_error "Common issues:"
        log_error "  - Incorrect database credentials in daygle_mail_archiver.conf"
        log_error "  - Database container not running or not healthy"
        log_error "  - Insufficient database permissions for user '$DB_USER'"
        log_error "  - Database '$DB_NAME' does not exist"
        exit 1
    fi
    
    # Check if backup file was created and has content
    if [ ! -s "$TEMP_BACKUP_DIR/database.sql" ]; then
        log_error "Database backup file is empty or was not created"
        exit 1
    fi
    
    log_success "Database backup created"
    
    # Copy daygle_mail_archiver.conf file
    log_info "Backing up configuration file..."
    if [ -f "$ROOT_DIR/daygle_mail_archiver.conf" ]; then
        cp "$ROOT_DIR/daygle_mail_archiver.conf" "$TEMP_BACKUP_DIR/daygle_mail_archiver.conf"
        log_success "Configuration file (daygle_mail_archiver.conf) backed up"
    else
        log_warning "daygle_mail_archiver.conf file not found, skipping"
    fi
    
    # Create metadata file
    cat > "$TEMP_BACKUP_DIR/backup_metadata.txt" <<EOF
Daygle Mail Archiver Backup
============================
Backup Date: $(date)
Backup Timestamp: $TIMESTAMP
Database: $DB_NAME
Database User: $DB_USER

Contents:
- database.sql: Full PostgreSQL database dump
- daygle_mail_archiver.conf: Configuration file with encryption keys

IMPORTANT: Keep this backup secure as it contains:
- IMAP_PASSWORD_KEY: Required to decrypt IMAP account passwords
- SESSION_SECRET: Required for session cookies
- Database credentials

To restore this backup:
  ./backup_restore.sh restore daygle_mail_archiver_backup_${TIMESTAMP}.tar.gz
EOF
    
    log_info "Creating compressed backup archive..."
    
    # Create tar.gz archive
    BACKUP_FILE="$BACKUP_DIR/daygle_mail_archiver_backup_${TIMESTAMP}.tar.gz"
    # Readable by the current user only: the archive contains the encryption keys
    if ! (umask 077 && tar -czf "$BACKUP_FILE" -C "$TEMP_BACKUP_DIR" .); then
        rm -f "$BACKUP_FILE"
        log_error "Failed to create backup archive"
        exit 1
    fi

    BACKUP_SIZE=$(du -h "$BACKUP_FILE" | cut -f1)
    log_success "Backup completed successfully!"
    log_info "Backup file: $BACKUP_FILE"
    log_info "Backup size: $BACKUP_SIZE"
    echo ""
    log_warning "IMPORTANT: Store this backup securely. It contains:"
    echo "  - Complete database with all emails"
    echo "  - Encryption keys (IMAP_PASSWORD_KEY, SESSION_SECRET)"
    echo "  - Database credentials"
    echo "  - Configuration file (daygle_mail_archiver.conf)"
}

# Run one SQL statement in the maintenance database
run_sql() {
    $DOCKER_COMPOSE exec -T db psql -U "$DB_USER" -d postgres -q -v ON_ERROR_STOP=1 -c "$1" < /dev/null
}

# Function to restore from backup
restore() {
    local backup_file="$1"
    
    # Check if backup file exists
    if [ ! -f "$backup_file" ]; then
        # Try in backups directory
        if [ -f "$BACKUP_DIR/$backup_file" ]; then
            backup_file="$BACKUP_DIR/$backup_file"
        else
            log_error "Backup file not found: $backup_file"
            exit 1
        fi
    fi
    
    log_warning "WARNING: This will overwrite your current database and configuration file!"
    log_warning "All existing data will be replaced with the backup."
    echo ""
    read -p "Are you sure you want to continue? (yes/no): " -r
    echo
    
    if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
        log_info "Restore cancelled"
        exit 0
    fi
    
    log_info "Starting restore process..."
    
    # Create temporary directory for extraction
    TEMP_RESTORE_DIR=$(mktemp -d)
    trap 'rm -rf "$TEMP_RESTORE_DIR"' EXIT
    
    # Extract backup
    log_info "Extracting backup archive..."
    if ! tar -xzf "$backup_file" -C "$TEMP_RESTORE_DIR"; then
        log_error "Failed to extract backup archive"
        exit 1
    fi
    
    # Validate backup contents
    if [ ! -f "$TEMP_RESTORE_DIR/database.sql" ]; then
        log_error "Invalid backup: database.sql not found"
        exit 1
    fi
    
    # The database settings come from the backup; the file itself is installed only
    # after the database was restored, so the keys always match the data.
    local restored_conf="$TEMP_RESTORE_DIR/daygle_mail_archiver.conf"
    if [ -f "$restored_conf" ]; then
        load_config "$restored_conf"
    else
        log_warning "No configuration file (daygle_mail_archiver.conf) found in backup"
    fi

    log_info "Restoring database..."
    log_warning "This may take several minutes for large databases..."
    cd "$ROOT_DIR"

    # Load the dump into a new database and swap it in only when that succeeded, so
    # a damaged or incompatible backup leaves the current data untouched.
    local new_db="${DB_NAME}_restore"
    run_sql "DROP DATABASE IF EXISTS \"$new_db\" WITH (FORCE)"
    run_sql "CREATE DATABASE \"$new_db\" OWNER \"$DB_USER\""
    if ! $DOCKER_COMPOSE exec -T db psql -U "$DB_USER" -d "$new_db" -q -v ON_ERROR_STOP=1 \
            < "$TEMP_RESTORE_DIR/database.sql" > /dev/null; then
        run_sql "DROP DATABASE IF EXISTS \"$new_db\" WITH (FORCE)" || true
        log_error "Database restore failed; your current database was not changed. Common issues:"
        log_error "  - Incompatible schema versions between backup and current version"
        log_error "  - Constraint violations or data integrity issues"
        log_error "  - Insufficient database permissions or disk space"
        log_error "Check the output above for specific error messages"
        exit 1
    fi

    log_info "Stopping the API and worker..."
    $DOCKER_COMPOSE stop api worker
    run_sql "DROP DATABASE IF EXISTS \"$DB_NAME\" WITH (FORCE)"
    run_sql "ALTER DATABASE \"$new_db\" RENAME TO \"$DB_NAME\""
    log_success "Database restored successfully"

    if [ -f "$restored_conf" ]; then
        if [ -f "$ROOT_DIR/daygle_mail_archiver.conf" ]; then
            cp "$ROOT_DIR/daygle_mail_archiver.conf" "$ROOT_DIR/daygle_mail_archiver.conf.backup_$(date +%Y%m%d_%H%M%S)"
            log_info "Current daygle_mail_archiver.conf backed up to daygle_mail_archiver.conf.backup_*"
        fi
        cp "$restored_conf" "$ROOT_DIR/daygle_mail_archiver.conf"
        log_success "Configuration file restored"

        # The database applies the restored password when it starts
        log_info "Restarting the database..."
        $DOCKER_COMPOSE restart db
        local attempts=0
        until $DOCKER_COMPOSE exec -T db pg_isready -q -U "$DB_USER" -d "$DB_NAME" < /dev/null; do
            if [ $attempts -ge 30 ]; then
                log_error "The database did not become ready in time"
                log_info "Check its logs, then start the system with: $DOCKER_COMPOSE up -d"
                exit 1
            fi
            sleep 2
            attempts=$((attempts + 1))
        done
    fi

    log_info "Starting the API and worker..."
    $DOCKER_COMPOSE start api worker

    log_success "Restore completed successfully!"
    log_info "System restored from backup: $(basename "$backup_file")"
    log_info "If the backup came from an older version, also run: ./update.sh --apply-db"
}

# Function to list available backups
list_backups() {
    log_info "Available backups in $BACKUP_DIR:"
    echo ""
    
    if [ ! -d "$BACKUP_DIR" ] || [ -z "$(ls -A "$BACKUP_DIR" 2>/dev/null)" ]; then
        log_warning "No backups found"
        exit 0
    fi
    
    # List backup files with details
    for backup in "$BACKUP_DIR"/daygle_mail_archiver_backup_*.tar.gz; do
        if [ -f "$backup" ]; then
            size=$(du -h "$backup" | cut -f1)
            # Try Linux format first, then macOS format
            date=$(stat -c %y "$backup" 2>/dev/null || stat -f "%Sm" -t "%Y-%m-%d %H:%M:%S" "$backup" 2>/dev/null || echo "unknown")
            echo -e "${GREEN}$(basename "$backup")${NC}"
            echo "  Size: $size"
            echo "  Created: $date"
            echo ""
        fi
    done
}

# Function to delete a backup
delete_backup() {
    local backup_file="$1"
    
    # Check if backup file exists
    if [ ! -f "$backup_file" ]; then
        # Try in backups directory
        if [ -f "$BACKUP_DIR/$backup_file" ]; then
            backup_file="$BACKUP_DIR/$backup_file"
        else
            log_error "Backup file not found: $backup_file"
            exit 1
        fi
    fi
    
    log_warning "This will permanently delete the backup file:"
    log_info "$(basename "$backup_file")"
    echo ""
    read -p "Are you sure you want to delete this backup? (yes/no): " -r
    echo
    
    if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
        log_info "Delete cancelled"
        exit 0
    fi
    
    if rm -f "$backup_file"; then
        log_success "Backup deleted: $(basename "$backup_file")"
    else
        log_error "Failed to delete backup"
        exit 1
    fi
}

# Function to show usage
show_usage() {
    cat <<EOF
Daygle Mail Archiver - Backup & Restore Script
===============================================

Usage:
  $(basename "$0") <command> [options]

Commands:
  backup                    Create a new backup of database and configuration file
  restore <backup_file>     Restore from a backup file
  list                      List all available backups
  delete <backup_file>      Delete a specific backup file

Examples:
  # Create a new backup (will prompt for save location)
  ./backup_restore.sh backup

  # List available backups
  ./backup_restore.sh list

  # Restore from a backup
  ./backup_restore.sh restore daygle_mail_archiver_backup_20240105_120000.tar.gz
  ./backup_restore.sh restore backups/daygle_mail_archiver_backup_20240105_120000.tar.gz

  # Delete a backup
  ./backup_restore.sh delete daygle_mail_archiver_backup_20240105_120000.tar.gz

Notes:
  - When creating a backup, you will be prompted to specify a save location
  - Default location is ./backups/ directory (press Enter to use default)
  - You can specify a custom path (e.g., /mnt/external/backups or ~/my-backups)
  - Backups include database dump and daygle_mail_archiver.conf configuration file
  - Configuration file contains encryption keys and database credentials
  - Always test restores on a non-production system first
  - Keep backups secure - they contain sensitive encryption keys

EOF
}

# Main script logic
main() {
    if [ $# -eq 0 ]; then
        show_usage
        exit 0
    fi
    
    local command="$1"
    
    case "$command" in
        backup)
            check_docker_compose
            check_containers
            load_config
            backup
            ;;
        restore)
            if [ $# -lt 2 ]; then
                log_error "Missing backup file argument"
                echo "Usage: $0 restore <backup_file.tar.gz>"
                exit 1
            fi
            check_docker_compose
            check_containers
            load_config
            restore "$2"
            ;;
        list)
            list_backups
            ;;
        delete)
            if [ $# -lt 2 ]; then
                log_error "Missing backup file argument"
                echo "Usage: $0 delete <backup_file.tar.gz>"
                exit 1
            fi
            delete_backup "$2"
            ;;
        help|--help|-h)
            show_usage
            ;;
        *)
            log_error "Unknown command: $command"
            echo ""
            show_usage
            exit 1
            ;;
    esac
}

# Run main function
main "$@"
