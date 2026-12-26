"""Gmail API client for fetching emails"""
import requests
import base64
from datetime import datetime, timedelta
from typing import List, Dict, Optional

# Mail that arrived while the last sync was running predates its completion, so
# a catch-up starts this much earlier. Messages already archived are recognised.
CATCH_UP_OVERLAP = timedelta(days=2)


class GmailClient:
    """Client for fetching emails from Gmail API"""
    
    def __init__(self, access_token: str, last_success: Optional[datetime] = None):
        """``last_success`` is when the account last synced completely, if ever."""
        self.access_token = access_token
        self.base_url = "https://gmail.googleapis.com/gmail/v1/users/me"
        self.headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json"
        }
        self.last_success = last_success
        # Mailbox position to resume from, captured by fetch_new_emails.
        self._sync_token: Optional[str] = None

    def list_messages(self, filters: Dict, page_token: Optional[str] = None, max_results: int = 100) -> Dict:
        """List one page of the messages matching ``filters`` (request parameters)."""
        params = {"maxResults": max_results, **filters}
        if page_token:
            params["pageToken"] = page_token

        response = requests.get(
            f"{self.base_url}/messages",
            headers=self.headers,
            params=params,
            timeout=30
        )
        response.raise_for_status()
        return response.json()
    
    def get_message(self, email_id: str) -> Dict:
        """Get full message details including raw content"""
        response = requests.get(
            f"{self.base_url}/messages/{email_id}",
            headers=self.headers,
            params={"format": "raw"},
            timeout=30
        )
        response.raise_for_status()
        return response.json()
    
    def get_message_raw(self, email_id: str) -> bytes:
        """Get message in RFC822 format"""
        email_data = self.get_message(email_id)
        
        # Gmail returns base64url encoded raw message
        if "raw" in email_data:
            raw_data = email_data["raw"]
            return base64.urlsafe_b64decode(raw_data + "=" * (-len(raw_data) % 4))

        return b""
    
    def get_sync_token(self) -> Optional[str]:
        """Get the history ID the next incremental sync should start from.

        This is the position captured *before* messages were listed. Reading the
        mailbox position after processing would skip mail that arrived meanwhile.
        """
        return self._sync_token

    def _get_current_history_id(self) -> Optional[str]:
        """Get the mailbox's current history ID, or None when it is unavailable."""
        try:
            response = requests.get(
                f"{self.base_url}/profile",
                headers=self.headers,
                timeout=30
            )
            response.raise_for_status()
            return response.json().get("historyId")
        except Exception:
            # Without a token the next run repeats the full sync, which is
            # slower but cannot miss anything.
            return None

    def list_history(self, start_history_id: str) -> List[Dict]:
        """Get message history changes since start_history_id (paginated).

        Raises requests.HTTPError on failure so callers can distinguish a stale
        history id (HTTP 404) from transient errors.
        """
        history = []
        page_token = None
        while True:
            params = {"startHistoryId": start_history_id, "historyTypes": "messageAdded"}
            if page_token:
                params["pageToken"] = page_token
            response = requests.get(
                f"{self.base_url}/history",
                headers=self.headers,
                params=params,
                timeout=30
            )
            response.raise_for_status()
            data = response.json()
            history.extend(data.get("history", []))
            if page_token is None:
                # The first page reports the mailbox position at the time of the
                # request; anything newer is picked up by the next sync.
                self._sync_token = data.get("historyId") or start_history_id
            page_token = data.get("nextPageToken")
            if not page_token:
                break
        return history
    
    def _list_all_ids(self, filters: Dict) -> List[str]:
        """List the ids of every message matching ``filters``."""
        email_ids = []
        page_token = None
        while True:
            result = self.list_messages(filters, page_token=page_token)
            # An empty result has no "messages" key; only nextPageToken tells
            # whether there is more.
            email_ids.extend(msg["id"] for msg in result.get("messages") or [])
            page_token = result.get("nextPageToken")
            if not page_token:
                return email_ids

    def fetch_new_emails(self, last_sync_token: Optional[str] = None) -> List[str]:
        """
        Fetch new email IDs since last sync.
        Returns list of email IDs to process.
        """
        if last_sync_token:
            # Use history API for incremental sync
            try:
                history = self.list_history(last_sync_token)
            except requests.exceptions.HTTPError as e:
                # A stale/expired history id (404) means the incremental sync
                # cannot continue; fall back to a full sync so mail keeps flowing.
                if e.response is None or e.response.status_code not in (404, 410):
                    raise
            else:
                # A message can appear in several history records, and every
                # autosave of a draft adds a short-lived one.
                added = [
                    record["message"]
                    for entry in history
                    for record in entry.get("messagesAdded", [])
                ]
                return list(dict.fromkeys(
                    message["id"] for message in added
                    if "DRAFT" not in message.get("labelIds", [])
                ))

        # Full sync: everything in the inbox.
        self._sync_token = self._get_current_history_id()
        email_ids = self._list_all_ids({"labelIds": "INBOX"})

        # The incremental sync covers the whole mailbox, so when it could not
        # continue, also catch up on mail that skipped the inbox since the last
        # sync. Not on older mail: it was never part of the archive, and
        # "delete after processing" would move all of it to the trash.
        if self.last_success:
            since = int((self.last_success - CATCH_UP_OVERLAP).timestamp())
            email_ids += self._list_all_ids({"q": f"-in:inbox -in:drafts -in:chats after:{since}"})

        return list(dict.fromkeys(email_ids))
    
    def delete_message(self, email_id: str) -> bool:
        """Delete a message by moving it to trash"""
        try:
            response = requests.post(
                f"{self.base_url}/messages/{email_id}/trash",
                headers=self.headers,
                timeout=30
            )
            response.raise_for_status()
            return True
        except Exception:
            return False
