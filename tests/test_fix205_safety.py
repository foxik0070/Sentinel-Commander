"""#41: a command that changes something or runs something is not called read-only."""
import pytest

from sentinel import safety

NOT_READING = [
    "echo $' ; touch /tmp/x #'", "echo $' ; rm -rf / #'", "printf -v $'a[\\x24(touch /tmp/x)]' %s 1",
    "printf -v 'a[$x]' %s 1", "systemctl -p status stop nginx", "systemctl -p show restart sshd",
    "systemctl --property status stop nginx", "systemctl -t show stop nginx", "loginctl -p show-user terminate-user root",
    "machinectl -p show poweroff box", "ip link s eth0 down", "ip route d default", "ip a f dev eth0",
    "ip -f inet addr del 192.0.2.1/32 dev lo", "ip link show; ip link set eth0 down", "smartctl -l scttempint,5,p /dev/sda",
    "smartctl -l scterc,70,70 /dev/sda", "grep -r . /root/.ssh", "cat /etc/shado?", "cat /etc//shadow", "cat /etc/./shadow",
    "cat /etc/x/../shadow", "yes", "cat /dev/zero", "awk 'BEGIN{s=\"sys\" \"tem\"; @s(\"id\")}'", "find . -{delete,print}",
    "ls \\; reboot", "date $X",
]
READING = [
    "systemctl status nginx", "systemctl -p ActiveState show nginx", "systemctl --type=service list-units",
    "systemctl list-units -t service --state=failed", "journalctl -u sshd -n 50", "ip addr", "ip -4 route show table main",
    "ip -s link show eth0", "ip route get 192.0.2.1", "awk '{print $1}' /var/log/syslog", "grep 'end$' /var/log/syslog",
    "grep \"a$\" /var/log/syslog", "grep \"a\\|b\" /var/log/syslog", "sed -n '$p' /var/log/syslog", "ls /var/log/*.log",
    "cat /etc/*-release", "cat /root/.ssh/authorized_keys", "smartctl -a /dev/sda", "smartctl -l error /dev/sda",
    "head -c 16 /dev/urandom",
]


@pytest.mark.parametrize("command", NOT_READING)
def test_not_read_only(command):
    score, reasons = safety.classify(command)
    assert score > 0 and reasons
    assert not safety._looks_readonly(command)


@pytest.mark.parametrize("command", READING)
def test_reading_stays_reading(command):
    assert safety.classify(command) == (0, [])
    assert safety._looks_readonly(command)


def test_plain_restart_is_scored_as_before():
    assert safety.classify("systemctl restart nginx") == (0, [])
