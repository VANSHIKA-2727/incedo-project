"""Controlled local-only Task API. No uploaded project code is executed here."""
import logging
import os
from pathlib import Path
import sqlite3

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        DATABASE=os.environ.get('TASK_DATABASE', str(Path(__file__).parent / 'instance/tasks.sqlite3')),
        APP_SERVICE_NAME=os.environ.get('APP_SERVICE_NAME', 'task-demo'),
        MAX_CONTENT_LENGTH=16 * 1024,
        DEBUG=False,
    )
    scenario = os.environ.get('DEMO_SCENARIO', 'healthy')
    if scenario not in ('healthy', 'missing-config'):
        raise ValueError('DEMO_SCENARIO must be healthy or missing-config')
    if scenario == 'missing-config':
        app.config['APP_SERVICE_NAME'] = ''
    if config:
        app.config.update(config)
    # One named application logger; no environment or request data in messages.
    logger = logging.getLogger('devsecops.demo')
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    # Avoid the dev server logging arbitrary URL/query contents.
    logging.getLogger('werkzeug').setLevel(logging.ERROR)
    app.logger = logger
    logger.info('application_startup')
    valid_config = isinstance(app.config['APP_SERVICE_NAME'], str) and bool(app.config['APP_SERVICE_NAME'].strip())
    logger.log(logging.INFO if valid_config else logging.ERROR,
               'configuration_valid' if valid_config else 'configuration_error required=APP_SERVICE_NAME')

    def connect():
        connection = sqlite3.connect(app.config['DATABASE'], timeout=2)
        connection.row_factory = sqlite3.Row
        return connection

    def database():
        if 'db' not in g:
            g.db = connect()
        return g.db

    @app.teardown_appcontext
    def close_database(_error=None):
        connection = g.pop('db', None)
        if connection is not None:
            connection.close()

    try:
        Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
        connection = connect()
        try:
            with connection:
                connection.execute('CREATE TABLE IF NOT EXISTS tasks ('
                                   'id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL)')
        finally:
            connection.close()
        logger.info('database_initialized')
    except (sqlite3.Error, OSError):
        logger.error('database_initialization_error')

    def ready():
        db_ok = False
        try:
            database().execute('SELECT id FROM tasks LIMIT 1').fetchone()
            db_ok = True
        except sqlite3.Error:
            logger.error('database_health_error')
        return valid_config and db_ok, db_ok

    @app.get('/health')
    def health():
        healthy, db_ok = ready()
        logger.log(logging.INFO if healthy else logging.WARNING,
                   'health_check status=%s', 'healthy' if healthy else 'unhealthy')
        return jsonify(status='healthy' if healthy else 'unhealthy',
                       checks={'configuration': valid_config, 'database': db_ok}), 200 if healthy else 503

    @app.before_request
    def require_ready():
        if request.path != '/health' and not ready()[0]:
            return jsonify(error='Application is not ready'), 503

    @app.get('/tasks')
    def list_tasks():
        # Bounded response; clients can page without unbounded memory growth.
        try:
            limit = int(request.args.get('limit', '100'))
            offset = int(request.args.get('offset', '0'))
            if not 1 <= limit <= 100 or not 0 <= offset <= 9223372036854775807:
                raise ValueError
        except ValueError:
            return jsonify(error='limit must be 1-100 and offset a nonnegative SQLite integer'), 400
        records = database().execute('SELECT id,title,description FROM tasks ORDER BY id LIMIT ? OFFSET ?',
                                     (limit, offset)).fetchall()
        return jsonify(tasks=[dict(row) for row in records])

    @app.get('/tasks/<int:task_id>')
    def get_task(task_id):
        if task_id > 9223372036854775807:
            return jsonify(error='Task not found'), 404
        row = database().execute('SELECT id,title,description FROM tasks WHERE id = ?', (task_id,)).fetchone()
        return (jsonify(dict(row)), 200) if row else (jsonify(error='Task not found'), 404)

    @app.post('/tasks')
    def create_task():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) - {'title', 'description'}:
            return jsonify(error='Supply a JSON object with title and optional description'), 400
        title, description = data.get('title'), data.get('description', '')
        if (not isinstance(title, str) or not title.strip() or len(title) > 200 or
                not isinstance(description, str) or len(description) > 2000 or
                '\x00' in title or '\x00' in description):
            return jsonify(error='title must contain 1-200 characters; description at most 2000; no NUL characters'), 400
        connection = database()
        with connection:
            cursor = connection.execute('INSERT INTO tasks(title,description) VALUES (?,?)', (title.strip(), description))
        logger.info('task_created id=%s', cursor.lastrowid)
        response = jsonify(id=cursor.lastrowid, title=title.strip(), description=description)
        response.headers['Location'] = f'/tasks/{cursor.lastrowid}'
        return response, 201

    @app.errorhandler(sqlite3.Error)
    def database_error(_error):
        logger.error('application_database_error')
        return jsonify(error='Database unavailable'), 503

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.name), error.code

    @app.errorhandler(Exception)
    def unexpected_error(_error):
        logger.error('application_error')
        return jsonify(error='Internal application error'), 500

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    return app


if __name__ == '__main__':
    # All-interface binding is explicit and intended only inside the controlled container.
    host = os.environ.get('TASK_HOST', '127.0.0.1')
    if host not in ('127.0.0.1', '0.0.0.0'):
        raise ValueError('TASK_HOST must be 127.0.0.1 or 0.0.0.0')
    create_app().run(host=host, port=5000, debug=False, use_reloader=False)
