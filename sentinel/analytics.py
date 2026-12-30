import numpy as np
from . import state, config

# ==============================================================================
# CONFIGURATION & THRESHOLDS — override via config.yaml analytics section
# ==============================================================================
MIN_ABS_DELTA = 100.0
MIN_R_SQUARED = 0.90
# Sensors: how far from the usual value of the last day, and how fast, a change must be
SENSOR_MIN_PCT = 0.20      # of the usual value, both as the distance and as the change per hour
SENSOR_MIN_DELTA = 3.0     # and at least this much in the unit of the sensor
SENSOR_SIGMAS = 4.0        # and outside the usual variation
SENSOR_MIN_BASE = 36       # readings (3 h) that say what is usual

def _cfg(key, default):
    return getattr(config, 'ANALYTICS', {}).get(key, default)

def CRITICAL_TTC_HOURS(): return _cfg('critical_ttc_hours', 24)
def WARNING_TTC_HOURS():  return _cfg('warning_ttc_hours', 72)

CAT_FILESYSTEM = "FS"
CAT_SENSOR = "HW"
CAT_SYSTEM = "SYSTEM"

def smooth_data(data, window_size=3):
    """Smooth data with a moving average to remove noise."""
    if len(data) < window_size:
        return data
    kernel = np.ones(window_size) / window_size
    return np.convolve(data, kernel, mode='valid')

def is_noise(current, history):
    """Detects whether this is just noise on small numbers."""
    avg = np.mean(history)
    std = np.std(history)
    
    if std < 0.5: return True
    if abs(avg) < 500 and abs(current - avg) < 20:
        return True
        
    return False

def sensor_trend(current, history):
    """Change per hour and R² when a sensor steadily leaves its usual range, None otherwise. Relative to the sensor itself:
    a room at 22 °C and a feed of 300 kW have nothing in common but "a fifth more within an hour"."""
    base, recent = np.asarray(history[:-12]), smooth_data(np.asarray(history[-12:]))
    if len(base) < SENSOR_MIN_BASE:
        return None
    usual = np.mean(base)
    least = max(SENSOR_MIN_DELTA, SENSOR_MIN_PCT * abs(usual))
    if abs(current - usual) < max(least, SENSOR_SIGMAS * np.std(base)):
        return None
    x = np.arange(len(recent))
    slope, intercept = np.polyfit(x, recent, 1)
    total = np.sum((recent - np.mean(recent)) ** 2)
    r_squared = 1 - np.sum((recent - (slope * x + intercept)) ** 2) / total if total else 0
    leaving = (slope > 0) == (current > usual)          # on the way back to normal there is nothing to report
    return (slope * 12, r_squared) if leaving and r_squared > MIN_R_SQUARED and abs(slope * 12) >= least else None


def predict_time_to_threshold(current_val, slope, threshold, points_per_hour=12):
    if slope == 0: return float('inf')
    steps_needed = (threshold - current_val) / slope
    if steps_needed < 0: return float('inf')
    return steps_needed / points_per_hour

def check_seasonality(current_val, history):
    if len(history) < 288: return False, None
    yesterday_avg = np.mean(history[0:3])
    if yesterday_avg == 0: return False, None
    deviation = abs(current_val - yesterday_avg) / abs(yesterday_avg)
    if deviation < 0.15:
        return True, f"Follows yesterday ({yesterday_avg:.1f})"
    return False, None

def analyze_trend(metric_name, current_val, category):
    history = state.get_metric_history(metric_name, limit=288)
    if len(history) < 12: return "OK", None

    recent_history = history[-12:]
    smoothed_history = smooth_data(recent_history, window_size=3)
    
    avg_long = np.mean(history)

    if category == CAT_SENSOR or "temp" in metric_name.lower() or "power" in metric_name.lower() or "gpu" in category.lower():
        trend = sensor_trend(current_val, history)
        if trend and not check_seasonality(current_val, history)[0]:
            return "WARNING", f"Trend detected (R²={trend[1]:.2f}, {trend[0]:+.1f}/h)"

    if is_noise(current_val, recent_history):
        return "OK", None

    # LINEAR REGRESSION CHECK
    x = np.arange(len(smoothed_history))
    slope, intercept = np.polyfit(x, smoothed_history, 1)
    
    y_pred = slope * x + intercept
    ss_res = np.sum((smoothed_history - y_pred) ** 2)
    ss_tot = np.sum((smoothed_history - np.mean(smoothed_history)) ** 2)
    r_squared = 1 - (ss_res / ss_tot) if ss_tot != 0 else 0
    
    change_per_hour = slope * 12 

    # 1. FILESYSTEM (Disk usage)
    if category == CAT_FILESYSTEM or "disk" in metric_name.lower():
        if r_squared > MIN_R_SQUARED:
            target_limit = 100.0 
            if "free" in metric_name.lower(): target_limit = 0.0
            
            hours_left = predict_time_to_threshold(current_val, slope, target_limit)
            
            if hours_left < CRITICAL_TTC_HOURS():
                return "CRITICAL", f"⚠️ KRITICKÉ: Disk bude plný za {hours_left:.1f}h! (Trend: {int(change_per_hour)}/h)"
            if hours_left < WARNING_TTC_HOURS():
                return "WARNING", f"Varování: Disk bude plný za {hours_left/24:.1f} dní."
            
            if abs(change_per_hour) > MIN_ABS_DELTA:
                 return "PREDICTION", f"Disk capacity changing: {int(change_per_hour)}/h (R²={r_squared:.2f})"

    # 2. SYSTEM (Generic)
    std_dev_long = np.std(history)
    if std_dev_long > 0:
        z_score = (current_val - avg_long) / std_dev_long
        if abs(z_score) > 4.0:
             is_seasonal, _ = check_seasonality(current_val, history)
             if not is_seasonal and abs(current_val - avg_long) > MIN_ABS_DELTA:
                return "WARNING", f"Anomálie: Hodnota mimo normál (Z-Score: {z_score:.1f})"

    return "OK", None


# ==============================================================================
# 446: Grouping issues into incidents
# ==============================================================================
# The dashboard shows dozens of isolated alerts even when it is often ONE
# incident (uplink outage → 5 hosts unreachable → 12 alerts). Grouping
# by creation time gives the AI and the human a whole instead of fragments.

from datetime import datetime, timezone   # noqa: E402


def _parse_ts(value):
    """Tolerant timestamp parsing to aware UTC. None on failure."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def group_incidents(issues, window_min: int = 2, min_size: int = 2) -> list:
    """Groups issues that appeared close together into incidents.

    Sorts by creation time and breaks the group as soon as the gap between
    consecutive issues exceeds `window_min`. Chaining is intentional: a cascade
    (uplink → hosts → services) arrives gradually, not at once, so a fixed window
    from the first alert would split it.

    Returns [{id, started_at, ended_at, span_min, hosts, plugins, severity,
            issue_count, issues}] sorted newest first.
    Issues without a usable time are skipped (they cannot be placed).
    """
    dated = []
    for i in issues or []:
        ts = _parse_ts(i.get('first_seen') or i.get('last_seen'))
        if ts:
            dated.append((ts, i))
    dated.sort(key=lambda x: x[0])

    groups, current = [], []
    for ts, issue in dated:
        if current and (ts - current[-1][0]).total_seconds() > window_min * 60:
            groups.append(current)
            current = []
        current.append((ts, issue))
    if current:
        groups.append(current)

    _sev_rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, '': 0}
    out = []
    for g in groups:
        if len(g) < min_size:
            continue
        items = [i for _, i in g]
        start, end = g[0][0], g[-1][0]
        worst = max((str(i.get('severity') or '').lower() for i in items),
                    key=lambda s: _sev_rank.get(s, 0), default='')
        out.append({
            "id": f"INC-{start.strftime('%Y%m%d-%H%M%S')}",
            "started_at": start.isoformat(),
            "ended_at": end.isoformat(),
            "span_min": round((end - start).total_seconds() / 60, 1),
            "hosts": sorted({str(i.get('host') or '?') for i in items}),
            "plugins": sorted({str(i.get('plugin_name') or '?') for i in items}),
            "severity": worst,
            "issue_count": len(items),
            "issues": [{
                "key": i.get('key', ''),
                "host": i.get('host', ''),
                "plugin_name": i.get('plugin_name', ''),
                "severity": i.get('severity', ''),
                "last_line": (i.get('last_line') or '')[:200],
                "first_seen": i.get('first_seen') or i.get('last_seen'),
            } for i in items],
        })
    out.sort(key=lambda x: x["started_at"], reverse=True)
    return out
