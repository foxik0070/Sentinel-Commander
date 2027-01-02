"""Messages between people: /api/messages (people_messages.py). Every route asks who the person is; nothing of a text is logged."""
import functools

from flask import Blueprint, jsonify, request

from .. import people_messages as pm, people_notify, utils
from ..auth import int_param, requires_auth


def refused(e):
    return jsonify(e.body), e.status


def create_blueprint(service):
    bp = Blueprint("messages", __name__)

    def for_person(fn):
        """fn(person, role, …) for a signed-in person, or for a key with the right to messages."""
        @functools.wraps(fn)
        def inner(**args):
            try:
                return jsonify(fn(*pm.me(), **args))
            except pm.Refused as e:
                return refused(e)
        return requires_auth(inner)

    def body():
        data = utils.request_json(request)
        return data if isinstance(data, dict) else {}

    def sent(done):
        pm.tell_live(service.socketio, pm.readers(done["talk"]), done["talk"], done["message"]["id"], "new")
        people_notify.tell(done.pop("tell"), done["talk"], "m", done["message"]["id"])
        return {"status": "ok", **done}

    @bp.route("/api/messages")
    @for_person
    def api_messages(who, role):
        return pm.overview(who, role, "en" if request.args.get("lang") == "en" else "cs")

    @bp.route("/api/messages/unread")
    @for_person
    def api_messages_unread(who, role):
        return {"unread": pm.unread(who, role)}

    @bp.route("/api/messages/people")
    @for_person
    def api_messages_people(who, role):
        return {"people": pm.people(who)}

    @bp.route("/api/messages/duty")
    @for_person
    def api_messages_duty(who, role):
        return pm.on_duty(who)

    @bp.route("/api/messages/export")
    @for_person
    def api_messages_export(who, role):
        return pm.export(who, role)

    @bp.route("/api/messages/talks/<talk>")
    @for_person
    def api_messages_talk(who, role, talk):
        before, after = (int_param(request.args.get(k), 0, 0, 2 ** 62) for k in ("before", "after"))
        return pm.page(talk, who, role, before, after, int_param(request.args.get("limit"), 50, 1, 100))

    @bp.route("/api/messages/talks/<talk>", methods=["POST"])
    @for_person
    def api_messages_post(who, role, talk):
        return sent(pm.post(talk, who, role, body().get("text")))

    @bp.route("/api/messages/private", methods=["POST"])
    @for_person
    def api_messages_private(who, role):
        data = body()
        return sent(pm.post_private(data.get("to"), who, data.get("text")))

    @bp.route("/api/messages/read", methods=["POST"])
    @for_person
    def api_messages_read(who, role):
        data = body()
        pm.mark_read(data.get("talk"), data.get("id"), who, role)
        pm.tell_live(service.socketio, [who], data["talk"], data["id"], "read")
        return {"status": "ok", "unread": pm.unread(who, role)}

    @bp.route("/api/messages/<int:mid>", methods=["DELETE"])
    @for_person
    def api_messages_delete(who, role, mid):
        talk = pm.delete(mid, who, role)
        pm.tell_live(service.socketio, pm.readers(talk), talk, mid, "deleted")
        people_notify.withdraw("m", mid)
        return {"status": "ok"}

    return bp
