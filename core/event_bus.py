"""
In-Process Event Bus for Secure File Transfer Monitoring System (SFTM).
Provides lightweight, thread-safe publish-subscribe decoupled event routing.
"""

import inspect
import logging
import threading
from typing import Callable, Dict, List, Optional, Any, Set, Tuple

from models.security_event import SecurityEvent


class EventBus:
    """
    Thread-safe in-process publish/subscribe event bus for SecurityEvents.
    
    Subscribers can filter by event_type, source, or receive all events.
    Callback failures are safely caught and logged without disrupting other subscribers.
    """

    def __init__(self, logger: Optional[logging.Logger] = None):
        self._lock = threading.RLock()
        self._subscribers: List[Tuple[Callable[[SecurityEvent], Any], Optional[str], Optional[str]]] = []
        self._logger = logger or logging.getLogger("sftm.event_bus")

    def subscribe(
        self,
        callback: Callable[[SecurityEvent], Any],
        event_type: Optional[str] = None,
        source: Optional[str] = None,
    ) -> None:
        """
        Subscribe a callback to security events.
        
        Args:
            callback: Callable accepting a single SecurityEvent instance.
            event_type: Optional event_type filter (e.g. 'file_created'). If None, matches all types.
            source: Optional source filter (e.g. 'filesystem'). If None, matches all sources.
        """
        if not callable(callback):
            raise TypeError("Subscriber callback must be callable")

        with self._lock:
            # Avoid duplicate identical subscriptions
            entry = (callback, event_type, source)
            if entry not in self._subscribers:
                self._subscribers.append(entry)

    def unsubscribe(
        self,
        callback: Callable[[SecurityEvent], Any],
        event_type: Optional[str] = None,
        source: Optional[str] = None,
    ) -> bool:
        """
        Unsubscribe a callback.
        
        If event_type and source are None, removes all subscriptions for this callback.
        Returns True if at least one subscription was removed, False otherwise.
        """
        with self._lock:
            initial_count = len(self._subscribers)
            if event_type is None and source is None:
                self._subscribers = [s for s in self._subscribers if s[0] != callback]
            else:
                self._subscribers = [
                    s for s in self._subscribers 
                    if not (s[0] == callback and s[1] == event_type and s[2] == source)
                ]
            return len(self._subscribers) < initial_count

    def publish(self, event: SecurityEvent) -> int:
        """
        Publish a SecurityEvent synchronously to all matching subscribers.
        
        Args:
            event: The SecurityEvent to publish.
            
        Returns:
            int: Number of subscribers that executed without error.
        """
        if not isinstance(event, SecurityEvent):
            raise TypeError(f"Published event must be a SecurityEvent instance, got {type(event).__name__}")

        with self._lock:
            # Snapshot matching subscribers under lock
            subscribers_snapshot = list(self._subscribers)

        successful_dispatches = 0

        for callback, filter_type, filter_source in subscribers_snapshot:
            # Check filter criteria
            if filter_type is not None and filter_type != event.event_type:
                continue
            if filter_source is not None and filter_source != event.source:
                continue

            try:
                callback(event)
                successful_dispatches += 1
            except Exception as e:
                self._logger.error(
                    f"Error in EventBus subscriber callback {getattr(callback, '__name__', str(callback))}: {e}",
                    exc_info=True
                )

        return successful_dispatches

    def clear(self) -> None:
        """Clear all subscribers."""
        with self._lock:
            self._subscribers.clear()

    @property
    def subscriber_count(self) -> int:
        """Return total active subscriptions."""
        with self._lock:
            return len(self._subscribers)
