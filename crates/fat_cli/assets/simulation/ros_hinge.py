"""Check FAT's recorded passive hinge over ROS 2 or through an offline bag."""

import math
import os
import time
import uuid

TYPE = "sensor_msgs/msg/JointState"
TOPIC = "/fat_demo/hinge"
MS = 1_000_000


def outgoing(rows, fault):
    for row in rows:
        stamp = row["physics_ms"] * MS
        angle = row["angle_rad"]
        if row["index"] == 1:
            if fault == "stale":
                stamp = 0
            elif fault == "degrees":
                angle = math.degrees(angle)
            elif fault == "sign":
                angle = -angle
        yield stamp, angle


def check_received(rows, messages):
    changes = []
    previous = None
    for i, (row, msg) in enumerate(zip(rows, messages, strict=True)):
        stamp = msg.header.stamp.sec * 1_000_000_000 + msg.header.stamp.nanosec
        if stamp != row["physics_ms"] * MS:
            raise ValueError(f"sample {i} expected {row['physics_ms'] * MS} ns, got {stamp} ns")
        if list(msg.name) != ["hinge"] or len(msg.position) != 1:
            raise ValueError(f"sample {i} expected one named hinge position")
        angle = msg.position[0]
        if not math.isfinite(angle) or not math.isclose(angle, row["angle_rad"], abs_tol=1e-12):
            raise ValueError(f"sample {i} expected {row['angle_rad']} rad, got {angle} rad")
        side = "IRQ HIGH" if angle >= 0 else "IRQ LOW"
        if side != row["observed"]:
            raise ValueError(f"sample {i} disagrees with the firmware response")
        if previous is not None and previous != side:
            changes.append(stamp // MS)
        previous = side
    return changes


def bag_roundtrip(path, rows, fault):
    import numpy as np
    from rosbags.rosbag2 import Reader, Writer
    from rosbags.typesys import Stores, get_typestore

    if path.exists():
        raise FileExistsError(f"bag directory already exists: {path}")
    store = get_typestore(Stores.ROS2_HUMBLE)
    header = store.types["std_msgs/msg/Header"]
    ros_time = store.types["builtin_interfaces/msg/Time"]
    joint = store.types[TYPE]
    with Writer(path, version=8) as writer:
        connection = writer.add_connection(TOPIC, TYPE, typestore=store)
        for i, (stamp, angle) in enumerate(outgoing(rows, fault)):
            hdr = header(ros_time(*divmod(stamp, 1_000_000_000)), "")
            msg = joint(hdr, ["hinge"], np.array([angle], dtype=np.float64), np.empty(0), np.empty(0))
            # Keep capture order independent of the deliberately stale header.
            writer.write(connection, i * 25 * MS, store.serialize_cdr(msg, TYPE))
    with Reader(path) as reader:
        for i, (connection, stamp, data) in enumerate(reader.messages()):
            if (connection.topic, connection.msgtype, stamp) != (TOPIC, TYPE, i * 25 * MS):
                raise ValueError(f"sample {i} has unexpected bag metadata")
            yield store.deserialize_cdr(data, TYPE)


def live_roundtrip(rows, fault):
    # Humble selects loopback. Replace any inherited peer list and disable multicast.
    os.environ["ROS_LOCALHOST_ONLY"] = "1"
    os.environ["RMW_IMPLEMENTATION"] = "rmw_cyclonedds_cpp"
    os.environ["CYCLONEDDS_URI"] = (
        '<CycloneDDS><Domain><General>'
        '<AllowMulticast>false</AllowMulticast></General></Domain></CycloneDDS>'
    )
    import rclpy
    from sensor_msgs.msg import JointState

    suffix = uuid.uuid4().hex
    topic = f"{TOPIC}/run_{suffix}"
    received = []
    rclpy.init(args=[], domain_id=73)
    try:
        sender = rclpy.create_node("fat_sender_" + suffix, enable_rosout=False)
        sink = rclpy.create_node("fat_consumer_" + suffix, enable_rosout=False)
        pub = sender.create_publisher(JointState, topic, 10)
        sink.create_subscription(JointState, topic, received.append, 10)
        deadline = time.monotonic() + 15
        while not pub.get_subscription_count():
            if time.monotonic() >= deadline:
                raise TimeoutError("localhost ROS 2 endpoints did not match")
            rclpy.spin_once(sink, timeout_sec=0.05)
        for i, (stamp, angle) in enumerate(outgoing(rows, fault)):
            msg = JointState()
            msg.header.stamp.sec, msg.header.stamp.nanosec = divmod(stamp, 1_000_000_000)
            msg.name, msg.position = ["hinge"], [float(angle)]
            pub.publish(msg)
            while len(received) <= i:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"no ROS 2 delivery for sample {i}")
                rclpy.spin_once(sink, timeout_sec=0.05)
        return received
    finally:
        rclpy.shutdown()


def deliver(rows, bag, fault):
    result = {
        "transport": "rosbag2" if bag else "ros2-localhost",
        "type": TYPE,
        "fault": fault,
        "passed": False,
    }
    try:
        messages = bag_roundtrip(bag, rows, fault) if bag else live_roundtrip(rows, fault)
        changes = check_received(rows, messages)
        result.update(passed=True, matched=len(rows), transition_ms=changes)
    except (ValueError, OSError, TypeError, KeyError, RuntimeError, ImportError) as exc:
        result["error"] = str(exc)
    return result
