"""
Unit tests for the thread-safe in-process EventBus.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.event_bus import EventBus
from models.security_event import SecurityEvent


class TestEventBus(unittest.TestCase):
    """Test suite for EventBus."""

    def setUp(self):
        self.bus = EventBus()

    def test_subscribe_and_publish_all(self):
        """Test general subscription receives all published events."""
        received = []
        self.bus.subscribe(lambda event: received.append(event))

        event = SecurityEvent(event_type="file_created", source="filesystem", action="create")
        count = self.bus.publish(event)

        self.assertEqual(count, 1)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].event_id, event.event_id)

    def test_filter_by_event_type(self):
        """Test subscriber filtering by specific event_type."""
        created_events = []
        deleted_events = []

        self.bus.subscribe(lambda e: created_events.append(e), event_type="file_created")
        self.bus.subscribe(lambda e: deleted_events.append(e), event_type="file_deleted")

        ev_create = SecurityEvent(event_type="file_created", source="filesystem", action="create")
        ev_delete = SecurityEvent(event_type="file_deleted", source="filesystem", action="delete")
        ev_modify = SecurityEvent(event_type="file_modified", source="filesystem", action="modify")

        self.bus.publish(ev_create)
        self.bus.publish(ev_delete)
        self.bus.publish(ev_modify)

        self.assertEqual(len(created_events), 1)
        self.assertEqual(created_events[0].event_id, ev_create.event_id)
        self.assertEqual(len(deleted_events), 1)
        self.assertEqual(deleted_events[0].event_id, ev_delete.event_id)

    def test_filter_by_source(self):
        """Test subscriber filtering by source."""
        fs_events = []
        sftp_events = []

        self.bus.subscribe(lambda e: fs_events.append(e), source="filesystem")
        self.bus.subscribe(lambda e: sftp_events.append(e), source="sftp_listener")

        ev_fs = SecurityEvent(event_type="file_modified", source="filesystem", action="modify")
        ev_sftp = SecurityEvent(event_type="file_transfer", source="sftp_listener", action="upload")

        self.bus.publish(ev_fs)
        self.bus.publish(ev_sftp)

        self.assertEqual(len(fs_events), 1)
        self.assertEqual(fs_events[0].event_id, ev_fs.event_id)
        self.assertEqual(len(sftp_events), 1)
        self.assertEqual(sftp_events[0].event_id, ev_sftp.event_id)

    def test_unsubscribe(self):
        """Test removing subscriptions."""
        received = []
        callback = lambda e: received.append(e)

        self.bus.subscribe(callback)
        self.assertEqual(self.bus.subscriber_count, 1)

        event = SecurityEvent(event_type="test", source="test", action="test")
        self.bus.publish(event)
        self.assertEqual(len(received), 1)

        removed = self.bus.unsubscribe(callback)
        self.assertTrue(removed)
        self.assertEqual(self.bus.subscriber_count, 0)

        # Publish again, should not receive
        self.bus.publish(event)
        self.assertEqual(len(received), 1)

    def test_callback_failure_isolation(self):
        """Verify that an exception in one callback does not break other subscribers."""
        received_second = []

        def failing_callback(event):
            raise RuntimeError("Simulated subscriber crash!")

        def healthy_callback(event):
            received_second.append(event)

        self.bus.subscribe(failing_callback)
        self.bus.subscribe(healthy_callback)

        event = SecurityEvent(event_type="alert", source="engine", action="test")
        # Should not raise exception
        dispatches = self.bus.publish(event)

        # Healthy callback executed successfully
        self.assertEqual(dispatches, 1)
        self.assertEqual(len(received_second), 1)
        self.assertEqual(received_second[0].event_id, event.event_id)

    def test_invalid_event_type_rejection(self):
        """Ensure publishing non-SecurityEvent objects raises TypeError."""
        with self.assertRaises(TypeError):
            self.bus.publish({"not": "a SecurityEvent"})  # type: ignore


if __name__ == "__main__":
    unittest.main()
