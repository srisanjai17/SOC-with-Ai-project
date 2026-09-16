"""
SOC with AI — Message Queue Abstraction

Provides a unified interface for message passing.
- Default: in-memory queue (zero dependencies, works immediately)
- Optional: Kafka or RabbitMQ backends for production scaling

Usage:
    from src.db.message_queue import message_queue
    message_queue.publish("alerts", {"title": "test"})
    msg = message_queue.subscribe("alerts")
"""

import threading
import time
import json
import logging
from collections import defaultdict
from typing import Any, Callable, Optional
from queue import Queue, Empty

logger = logging.getLogger("soc.queue")


class InMemoryQueue:
    """In-memory message queue using Python's Queue module."""

    def __init__(self):
        self._queues: dict[str, Queue] = defaultdict(lambda: Queue(maxsize=10000))
        self._subscribers: dict[str, list[Callable]] = defaultdict(list)
        self._stats = {"published": 0, "consumed": 0, "errors": 0}
        self._lock = threading.Lock()

    def publish(self, topic: str, message: dict) -> bool:
        """Publish a message to a topic."""
        try:
            msg = {
                "topic": topic,
                "data": message,
                "timestamp": time.time(),
                "id": f"{topic}_{self._stats['published']}",
            }
            self._queues[topic].put_nowait(msg)
            with self._lock:
                self._stats["published"] += 1

            # Notify synchronous subscribers
            for callback in self._subscribers.get(topic, []):
                try:
                    callback(msg)
                except Exception as exc:
                    logger.error(f"Error in message_queue: {exc}")
                    with self._lock:
                        self._stats["errors"] += 1

            return True
        except Exception as e:
            logger.warning(f"Publish error on {topic}: {e}")
            with self._lock:
                self._stats["errors"] += 1
            return False

    def consume(self, topic: str, timeout: float = 1.0) -> Optional[dict]:
        """Consume a single message from a topic."""
        try:
            msg = self._queues[topic].get(timeout=timeout)
            with self._lock:
                self._stats["consumed"] += 1
            return msg
        except Empty as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            return None

    def subscribe(self, topic: str, callback: Callable):
        """Subscribe to a topic with a synchronous callback."""
        self._subscribers[topic].append(callback)

    def unsubscribe(self, topic: str, callback: Callable):
        """Unsubscribe from a topic."""
        if callback in self._subscribers[topic]:
            self._subscribers[topic].remove(callback)

    def get_stats(self) -> dict:
        """Get queue statistics."""
        with self._lock:
            return {
                "backend": "in_memory",
                "topics": list(self._queues.keys()),
                "topic_depths": {
                    t: q.qsize() for t, q in self._queues.items()
                },
                **self._stats,
            }

    def flush(self, topic: str = ""):
        """Flush messages from a topic or all topics."""
        if topic:
            while not self._queues[topic].empty():
                try:
                    self._queues[topic].get_nowait()
                except Empty as exc:
                    logger.debug("Optional dependency not available: %s" % exc)
                    break
        else:
            for q in self._queues.values():
                while not q.empty():
                    try:
                        q.get_nowait()
                    except Empty as exc:
                        logger.debug("Optional dependency not available: %s" % exc)
                        break


class KafkaQueue:
    """Kafka message queue backend (requires kafka-python)."""

    def __init__(self, bootstrap_servers: str = "localhost:9092"):
        try:
            from kafka import KafkaProducer, KafkaConsumer
            self._producer = KafkaProducer(
                bootstrap_servers=bootstrap_servers,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            )
            self._bootstrap = bootstrap_servers
            self._stats = {"published": 0, "consumed": 0, "errors": 0}
            logger.info(f"Kafka queue connected to {bootstrap_servers}")
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            raise ImportError("kafka-python required: pip install kafka-python")
        except Exception as e:
            logger.error("Unexpected error: %s" % e)
            raise ConnectionError(f"Cannot connect to Kafka: {e}")

    def publish(self, topic: str, message: dict) -> bool:
        try:
            self._producer.send(topic, value=message)
            self._producer.flush()
            self._stats["published"] += 1
            return True
        except Exception as e:
            logger.warning(f"Kafka publish error: {e}")
            self._stats["errors"] += 1
            return False

    def consume(self, topic: str, timeout: float = 1.0) -> Optional[dict]:
        try:
            consumer = KafkaConsumer(
                topic,
                bootstrap_servers=self._bootstrap,
                auto_offset_reset="latest",
                consumer_timeout_ms=int(timeout * 1000),
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
            )
            for msg in consumer:
                consumer.close()
                self._stats["consumed"] += 1
                return msg.value
            consumer.close()
            return None
        except Exception as exc:
            logger.error(f"Error in message_queue: {exc}")
            return None

    def get_stats(self) -> dict:
        return {"backend": "kafka", "bootstrap": self._bootstrap, **self._stats}


class RabbitMQQueue:
    """RabbitMQ message queue backend (requires pika)."""

    def __init__(self, url: str = "amqp://guest:guest@localhost:5672/"):
        try:
            import pika
            self._params = pika.URLParameters(url)
            self._url = url
            self._stats = {"published": 0, "consumed": 0, "errors": 0}
            logger.info(f"RabbitMQ queue configured: {url.split('@')[-1]}")
        except ImportError as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            raise ImportError("pika required: pip install pika")

    def _get_connection(self):
        import pika
        return pika.BlockingConnection(self._params)

    def publish(self, topic: str, message: dict) -> bool:
        try:
            conn = self._get_connection()
            ch = conn.channel()
            ch.queue_declare(queue=topic, durable=True)
            ch.basic_publish(
                exchange="", routing_key=topic,
                body=json.dumps(message),
                properties=pika.BasicProperties(delivery_mode=2),
            )
            conn.close()
            self._stats["published"] += 1
            return True
        except Exception as e:
            logger.warning(f"RabbitMQ publish error: {e}")
            self._stats["errors"] += 1
            return False

    def consume(self, topic: str, timeout: float = 1.0) -> Optional[dict]:
        try:
            conn = self._get_connection()
            ch = conn.channel()
            ch.queue_declare(queue=topic, durable=True)
            method, _, body = ch.basic_get(queue=topic, auto_ack=True)
            conn.close()
            if method:
                self._stats["consumed"] += 1
                return json.loads(body)
            return None
        except Exception as exc:
            logger.error(f"Error in message_queue: {exc}")
            return None

    def get_stats(self) -> dict:
        return {"backend": "rabbitmq", "url": self._url.split("@")[-1], **self._stats}


class MessageQueue:
    """Unified message queue interface."""

    def __init__(self, backend: str = "memory", **kwargs):
        if backend == "kafka":
            self._queue = KafkaQueue(**kwargs)
        elif backend == "rabbitmq":
            self._queue = RabbitMQQueue(**kwargs)
        else:
            self._queue = InMemoryQueue()

        # Pre-create standard topics
        self.TOPIC_ALERTS = "alerts"
        self.TOPIC_TRAFFIC = "traffic"
        self.TOPIC_SCANS = "file_scans"
        self.TOPIC_INCIDENTS = "incidents"
        self.TOPIC_FEEDBACK = "feedback"
        self.TOPIC_RESPONSE = "response_actions"
        self.TOPIC_SYSTEM = "system"

    def publish(self, topic: str, message: dict) -> bool:
        return self._queue.publish(topic, message)

    def consume(self, topic: str, timeout: float = 1.0) -> Optional[dict]:
        return self._queue.consume(topic, timeout)

    def subscribe(self, topic: str, callback: Callable):
        self._queue.subscribe(topic, callback)

    def get_stats(self) -> dict:
        return self._queue.get_stats()

    def flush(self, topic: str = ""):
        self._queue.flush(topic)


# Module-level singleton (in-memory by default)
message_queue = MessageQueue(backend="memory")
