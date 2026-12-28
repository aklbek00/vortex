import os
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "CHANGE-ME-IN-.env-before-deploy")
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///vortex.db").replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "static", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
oauth = OAuth(app)
if os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"):
    oauth.register(
        name="google",
        client_id=os.getenv("GOOGLE_CLIENT_ID"),
        client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )

def now():
    return datetime.now(timezone.utc)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    email = db.Column(db.String(160), unique=True, nullable=False)
    password_hash = db.Column(db.String(255))
    google_sub = db.Column(db.String(120), unique=True)
    bio = db.Column(db.String(300), default="")
    avatar = db.Column(db.String(255), default="")
    role = db.Column(db.String(20), default="user", nullable=False)
    is_banned = db.Column(db.Boolean, default=False, nullable=False)
    ban_until = db.Column(db.DateTime(timezone=True))
    ban_reason = db.Column(db.String(300), default="")
    created_at = db.Column(db.DateTime(timezone=True), default=now)

    @property
    def is_active(self):
        if self.is_banned and self.ban_until and self.ban_until <= now():
            self.is_banned = False
            self.ban_until = None
            self.ban_reason = ""
            db.session.commit()
        return not self.is_banned

class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    body = db.Column(db.Text, default="")
    media = db.Column(db.String(255), default="")
    media_type = db.Column(db.String(20), default="text")
    created_at = db.Column(db.DateTime(timezone=True), default=now)
    user = db.relationship("User")

class Follow(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    follower_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    followed_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    __table_args__ = (db.UniqueConstraint("follower_id", "followed_id"),)

class Like(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    post_id = db.Column(db.Integer, db.ForeignKey("post.id"), nullable=False)
    __table_args__ = (db.UniqueConstraint("user_id", "post_id"),)

class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    post_id = db.Column(db.Integer, db.ForeignKey("post.id"), nullable=False)
    body = db.Column(db.String(1000), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now)
    user = db.relationship("User")

class Story(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    media = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now)
    user = db.relationship("User")

class Group(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(500), default="")
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now)
    owner = db.relationship("User")

class GroupMember(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey("group.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    __table_args__ = (db.UniqueConstraint("group_id", "user_id"),)

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    body = db.Column(db.String(4000), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now)
    sender = db.relationship("User", foreign_keys=[sender_id])

class Report(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    reporter_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    target_type = db.Column(db.String(20), nullable=False)
    target_id = db.Column(db.Integer, nullable=False)
    reason = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), default="open")
    created_at = db.Column(db.DateTime(timezone=True), default=now)

class AdminLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.String(500), default="")
    created_at = db.Column(db.DateTime(timezone=True), default=now)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

@app.before_request
def enforce_ban():
    if current_user.is_authenticated and not current_user.is_active:
        reason = current_user.ban_reason or "не указана"
        logout_user()
        flash("Ваш аккаунт заблокирован. Причина: " + reason, "error")
        return redirect(url_for("login"))

def owner_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role not in ("owner", "admin"):
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

def allowed_upload(file):
    ext = os.path.splitext(file.filename.lower())[1]
    return ext in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".webm", ".mov"}

@app.route("/")
def index():
    posts = Post.query.order_by(Post.created_at.desc()).limit(50).all()
    stories = Story.query.filter(Story.created_at >= now() - timedelta(hours=24)).order_by(Story.created_at.desc()).all()
    return render_template("index.html", posts=posts, stories=stories)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8 or "@" not in email:
            flash("Проверь имя, email и пароль (минимум 8 символов).", "error")
        elif User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Имя или email уже заняты.", "error")
        else:
            user = User(username=username, email=email, password_hash=generate_password_hash(password))
            db.session.add(user); db.session.commit()
            login_user(user); flash("Добро пожаловать в VORTEX!", "success")
            return redirect(url_for("index"))
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = User.query.filter_by(email=request.form.get("email", "").strip().lower()).first()
        if user and user.password_hash and check_password_hash(user.password_hash, request.form.get("password", "")):
            if not user.is_active:
                flash("Этот аккаунт заблокирован.", "error")
            else:
                login_user(user); return redirect(url_for("index"))
        else:
            flash("Неверный email или пароль.", "error")
    return render_template("auth.html", mode="login")

@app.route("/auth/google")
def google_login():
    if "google" not in oauth._clients:
        flash("Google OAuth ещё не настроен. Добавьте GOOGLE_CLIENT_ID и GOOGLE_CLIENT_SECRET в .env.", "error")
        return redirect(url_for("login"))
    return oauth.google.authorize_redirect(url_for("google_callback", _external=True))

@app.route("/auth/google/callback")
def google_callback():
    token = oauth.google.authorize_access_token()
    info = token.get("userinfo") or oauth.google.userinfo()
    if not info or not info.get("email") or not info.get("email_verified"):
        flash("Google не подтвердил email.", "error"); return redirect(url_for("login"))
    user = User.query.filter((User.google_sub == info["sub"]) | (User.email == info["email"].lower())).first()
    if not user:
        stem = (info.get("name") or info["email"].split("@")[0]).replace(" ", "")[:30]
        username, n = stem or "vortexuser", 1
        while User.query.filter_by(username=username).first():
            n += 1; username = f"{stem[:26]}{n}"
        user = User(username=username, email=info["email"].lower(), google_sub=info["sub"])
        db.session.add(user)
    else:
        user.google_sub = info["sub"]
    db.session.commit()
    if not user.is_active:
        flash("Этот аккаунт заблокирован.", "error"); return redirect(url_for("login"))
    login_user(user); return redirect(url_for("index"))

@app.route("/logout")
@login_required
def logout():
    logout_user(); return redirect(url_for("index"))

@app.route("/post", methods=["POST"])
@login_required
def create_post():
    body = request.form.get("body", "").strip()
    file = request.files.get("media")
    media_name, media_type = "", "text"
    if file and file.filename:
        if not allowed_upload(file):
            flash("Этот формат файла не поддерживается.", "error"); return redirect(url_for("index"))
        media_name = f"{current_user.id}_{int(now().timestamp())}_{secure_filename(file.filename)}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], media_name))
        media_type = "video" if os.path.splitext(media_name)[1].lower() in {".mp4", ".webm", ".mov"} else "image"
    if body or media_name:
        db.session.add(Post(user_id=current_user.id, body=body, media=media_name, media_type=media_type))
        db.session.commit()
    return redirect(url_for("index"))

@app.route("/like/<int:post_id>", methods=["POST"])
@login_required
def like(post_id):
    post = db.session.get(Post, post_id) or abort(404)
    existing = Like.query.filter_by(user_id=current_user.id, post_id=post.id).first()
    if existing: db.session.delete(existing)
    else: db.session.add(Like(user_id=current_user.id, post_id=post.id))
    db.session.commit()
    return redirect(request.referrer or url_for("index"))

@app.route("/comment/<int:post_id>", methods=["POST"])
@login_required
def comment(post_id):
    post = db.session.get(Post, post_id) or abort(404)
    body = request.form.get("body", "").strip()
    if body: db.session.add(Comment(user_id=current_user.id, post_id=post.id, body=body[:1000])); db.session.commit()
    return redirect(request.referrer or url_for("index"))

@app.route("/u/<username>")
def profile(username):
    user = User.query.filter_by(username=username).first_or_404()
    posts = Post.query.filter_by(user_id=user.id).order_by(Post.created_at.desc()).all()
    followers = Follow.query.filter_by(followed_id=user.id).count()
    following = Follow.query.filter_by(follower_id=user.id).count()
    return render_template("profile.html", profile_user=user, posts=posts, followers=followers, following=following)

@app.route("/follow/<int:user_id>", methods=["POST"])
@login_required
def follow(user_id):
    target = db.session.get(User, user_id) or abort(404)
    if target.id != current_user.id and not Follow.query.filter_by(follower_id=current_user.id, followed_id=target.id).first():
        db.session.add(Follow(follower_id=current_user.id, followed_id=target.id)); db.session.commit()
    return redirect(request.referrer or url_for("profile", username=target.username))

@app.route("/search")
def search():
    q = request.args.get("q", "").strip()
    users = User.query.filter(User.username.ilike(f"%{q}%")).limit(30).all() if q else []
    return render_template("search.html", users=users, q=q)

@app.route("/stories", methods=["GET", "POST"])
@login_required
def stories():
    if request.method == "POST":
        file = request.files.get("media")
        if not file or not file.filename or not allowed_upload(file):
            flash("Выбери фото или видео.", "error")
        else:
            name = f"story_{current_user.id}_{int(now().timestamp())}_{secure_filename(file.filename)}"
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], name))
            db.session.add(Story(user_id=current_user.id, media=name)); db.session.commit()
        return redirect(url_for("index"))
    items = Story.query.filter(Story.created_at >= now() - timedelta(hours=24)).order_by(Story.created_at.desc()).all()
    return render_template("stories.html", stories=items)

@app.route("/reels")
def reels():
    posts = Post.query.filter(Post.media_type == "video").order_by(Post.created_at.desc()).all()
    return render_template("reels.html", posts=posts)

@app.route("/groups", methods=["GET", "POST"])
@login_required
def groups():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if name:
            group = Group(name=name[:80], description=request.form.get("description", "")[:500], owner_id=current_user.id)
            db.session.add(group); db.session.commit()
            db.session.add(GroupMember(group_id=group.id, user_id=current_user.id)); db.session.commit()
        return redirect(url_for("groups"))
    return render_template("groups.html", groups=Group.query.order_by(Group.created_at.desc()).all())

@app.route("/messages", methods=["GET", "POST"])
@login_required
def messages():
    if request.method == "POST":
        receiver = User.query.filter_by(username=request.form.get("username", "")).first()
        body = request.form.get("body", "").strip()
        if receiver and receiver.id != current_user.id and body:
            db.session.add(Message(sender_id=current_user.id, receiver_id=receiver.id, body=body[:4000])); db.session.commit()
        else: flash("Проверь имя получателя и текст.", "error")
        return redirect(url_for("messages"))
    msgs = Message.query.filter((Message.sender_id == current_user.id) | (Message.receiver_id == current_user.id)).order_by(Message.created_at.desc()).limit(100).all()
    return render_template("messages.html", messages=msgs)

@app.route("/report/<target_type>/<int:target_id>", methods=["POST"])
@login_required
def report(target_type, target_id):
    if target_type not in ("user", "post", "comment", "group"): abort(400)
    reason = request.form.get("reason", "").strip()
    if reason:
        db.session.add(Report(reporter_id=current_user.id, target_type=target_type, target_id=target_id, reason=reason[:500]))
        db.session.commit(); flash("Жалоба отправлена модераторам.", "success")
    return redirect(request.referrer or url_for("index"))

@app.route("/admin")
@owner_required
def admin():
    return render_template("admin.html",
        users=User.query.order_by(User.created_at.desc()).limit(100).all(),
        reports=Report.query.filter_by(status="open").order_by(Report.created_at.desc()).all(),
        posts=Post.query.order_by(Post.created_at.desc()).limit(30).all(),
        user_count=User.query.count(), post_count=Post.query.count(), report_count=Report.query.filter_by(status="open").count())

@app.route("/admin/role/<int:user_id>", methods=["POST"])
@owner_required
def set_role(user_id):
    user = db.session.get(User, user_id) or abort(404)
    role = request.form.get("role")
    if user.id == current_user.id:
        flash("Нельзя изменить собственную роль через эту форму.", "error")
    elif role in ("user", "moderator", "admin"):
        user.role = role
        db.session.add(AdminLog(admin_id=current_user.id, action="role_change", details=f"{user.username}: {role}"))
        db.session.commit()
    return redirect(url_for("admin"))

@app.route("/admin/ban/<int:user_id>", methods=["POST"])
@owner_required
def ban_user(user_id):
    user = db.session.get(User, user_id) or abort(404)
    if user.id == current_user.id or user.role == "owner":
        flash("Нельзя заблокировать владельца.", "error")
    else:
        duration = request.form.get("duration", "permanent")
        user.is_banned = True
        user.ban_reason = request.form.get("reason", "Нарушение правил")[:300]
        if duration == "1d": user.ban_until = now() + timedelta(days=1)
        elif duration == "7d": user.ban_until = now() + timedelta(days=7)
        elif duration == "30d": user.ban_until = now() + timedelta(days=30)
        else: user.ban_until = None
        db.session.add(AdminLog(admin_id=current_user.id, action="ban", details=f"{user.username}: {user.ban_reason}"))
        db.session.commit()
    return redirect(url_for("admin"))

@app.route("/admin/unban/<int:user_id>", methods=["POST"])
@owner_required
def unban_user(user_id):
    user = db.session.get(User, user_id) or abort(404)
    if user.role != "owner":
        user.is_banned = False; user.ban_until = None; user.ban_reason = ""
        db.session.add(AdminLog(admin_id=current_user.id, action="unban", details=user.username)); db.session.commit()
    return redirect(url_for("admin"))

@app.route("/admin/report/<int:report_id>", methods=["POST"])
@owner_required
def close_report(report_id):
    item = db.session.get(Report, report_id) or abort(404)
    item.status = "closed"; db.session.commit()
    return redirect(url_for("admin"))

@app.route("/admin/delete-post/<int:post_id>", methods=["POST"])
@owner_required
def delete_post(post_id):
    post = db.session.get(Post, post_id) or abort(404)
    Like.query.filter_by(post_id=post.id).delete()
    Comment.query.filter_by(post_id=post.id).delete()
    db.session.delete(post); db.session.commit()
    db.session.add(AdminLog(admin_id=current_user.id, action="delete_post", details=str(post_id))); db.session.commit()
    return redirect(url_for("admin"))

@app.cli.command("init-db")
def init_db():
    db.create_all()
    print("VORTEX database initialized.")

@app.cli.command("make-owner")
def make_owner():
    import click
    email = click.prompt("Email аккаунта, который станет OWNER")
    user = User.query.filter_by(email=email.lower()).first()
    if not user:
        print("Сначала зарегистрируй этот аккаунт.")
        return
    user.role = "owner"; db.session.commit()
    print(f"{user.username} теперь OWNER.")

@app.errorhandler(403)
def forbidden(e): return render_template("error.html", code=403, message="Доступ запрещён"), 403
@app.errorhandler(404)
def not_found(e): return render_template("error.html", code=404, message="Страница не найдена"), 404

if __name__ == "__main__":
    with app.app_context(): db.create_all()
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
