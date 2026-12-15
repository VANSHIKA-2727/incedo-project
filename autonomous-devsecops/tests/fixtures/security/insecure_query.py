"""SCAN ONLY. Never import or execute. SQL injection category fixture."""
def find_task(connection, user_supplied_title):
    return connection.execute("SELECT id FROM tasks WHERE title = '" + user_supplied_title + "'")
