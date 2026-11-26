
import sqlite3
import tkinter as tk
from tkinter import messagebox
import hashlib
import secrets
import hmac


# ---------------- DATABASE CONNECTION ----------------

conn = sqlite3.connect("contact_manager.db")
conn.execute("PRAGMA foreign_keys = ON")
cursor = conn.cursor()

print("Database connected successfully")

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_name TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL
)
""")

conn.commit()
print("User table created successfully")

cursor.execute("""
CREATE TABLE IF NOT EXISTS contacts(
    contact_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    phone_no TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
)
""")

conn.commit()
print("Contacts table created successfully")


# ---------------- PASSWORD FUNCTIONS ----------------

def generate_salt():
    return secrets.token_bytes(16)


def hash_password(password, salt):
    password_bytes = password.encode()

    hashed_password = hashlib.pbkdf2_hmac(
        "sha256",
        password_bytes,
        salt,
        310000
    )

    return hashed_password


# ---------------- MAIN WINDOW ----------------

window = tk.Tk()
window.title("Secure Contact Manager")
window.geometry("500x500")
window.configure(bg="#eaf2ff")


heading = tk.Label(
    window,
    text="Create Your Account",
    font=("Arial", 20, "bold"),
    bg="#eaf2ff",
    fg="#1e3a8a"
)
heading.pack(pady=20)


# ---------------- REGISTRATION FIELDS ----------------

user_name = tk.Label(
    window,
    text="Username",
    font=("Arial", 12),
    bg="#eaf2ff",
    fg="#1e3a8a"
)
user_name.pack(pady=5)

username_entry = tk.Entry(
    window,
    font=("Arial", 12),
    width=30
)
username_entry.pack(pady=5)


password = tk.Label(
    window,
    text="Password",
    font=("Arial", 12),
    bg="#eaf2ff",
    fg="#1e3a8a"
)
password.pack(pady=5)

password_entry = tk.Entry(
    window,
    font=("Arial", 12),
    width=30,
    show="*"
)
password_entry.pack(pady=5)


confirm_password = tk.Label(
    window,
    text="Confirm Password",
    font=("Arial", 12),
    bg="#eaf2ff",
    fg="#1e3a8a"
)
confirm_password.pack(pady=5)

confirm_password_entry = tk.Entry(
    window,
    font=("Arial", 12),
    width=30,
    show="*"
)
confirm_password_entry.pack(pady=5)


# ---------------- REGISTER FUNCTION ----------------

def register_user():

    username = username_entry.get().strip()
    password = password_entry.get()
    confirm_password = confirm_password_entry.get()

    if username == "" or password == "" or confirm_password == "":
        messagebox.showerror(
            "Error",
            "Please fill in all fields"
        )
        return

    if password != confirm_password:
        messagebox.showerror(
            "Error",
            "Passwords do not match"
        )
        return

    cursor.execute(
        "SELECT user_name FROM users WHERE user_name = ?",
        (username,)
    )

    existing_user = cursor.fetchone()

    if existing_user:
        messagebox.showerror(
            "Error",
            "Username already exists. Choose another username."
        )
        return

    get_salt = generate_salt()
    hashed_password = hash_password(password, get_salt)

    cursor.execute(
        """
        INSERT INTO users(user_name, password_hash, salt)
        VALUES (?, ?, ?)
        """,
        (username, hashed_password.hex(), get_salt.hex())
    )

    conn.commit()

    print("New user registered:", username)

    messagebox.showinfo(
        "Success",
        "Account created successfully!"
    )

    username_entry.delete(0, tk.END)
    password_entry.delete(0, tk.END)
    confirm_password_entry.delete(0, tk.END)


register_button = tk.Button(
    window,
    text="Register",
    font=("Arial", 12, "bold"),
    width=20,
    bg="#1e3a8a",
    fg="white",
    command=register_user
)
register_button.pack(pady=20)


# ---------------- LOGIN FUNCTION ----------------

def login_user():

    username = login_username_entry.get().strip()
    password = login_password_entry.get()

    if username == "" or password == "":
        messagebox.showerror(
            "Error",
            "Please fill in all fields"
        )
        return

    cursor.execute(
        """
        SELECT user_id, password_hash, salt
        FROM users
        WHERE user_name = ?
        """,
        (username,)
    )

    user = cursor.fetchone()

    if user is None:
        messagebox.showerror(
            "Error",
            "Username not found"
        )
        return

    current_user_id = user[0]
    saved_hash = user[1]
    saved_salt = user[2]

    salt = bytes.fromhex(saved_salt)

    entered_hash = hash_password(password, salt)

    if hmac.compare_digest(saved_hash, entered_hash.hex()):

        messagebox.showinfo(
            "Success",
            "Login successful!"
        )

        open_contact_manager(current_user_id)

    else:
        messagebox.showerror(
            "Error",
            "Incorrect password"
        )


# ---------------- CONTACT MANAGER ----------------

def open_contact_manager(current_user_id):

    contact_window = tk.Toplevel(window)
    contact_window.title("My Contact Manager")
    contact_window.geometry("650x550")
    contact_window.configure(bg="#f2f2f2")

    heading = tk.Label(
    contact_window,
    text="SECURE CONTACT MANAGER",
    font=("Arial", 18, "bold"),
    bg="#f2f2f2",
    fg="#222222"
)
    heading.pack(pady=20)
    contact_window.title("Contact Manager")
    contact_window.geometry("400x500")
    contact_window.configure(bg="#eaf2ff")

    heading = tk.Label(
        contact_window,
        text="Welcome to Contact Manager",
        font=("Arial", 20, "bold"),
        bg="#eaf2ff",
        fg="#1e3a8a"
    )
    heading.pack(pady=15)

    # Contact name
    name_label = tk.Label(
        contact_window,
        text="Contact Name",
        font=("Arial", 12),
        bg="#eaf2ff",
        fg="#1e3a8a"
    )
    name_label.pack(pady=5)

    name_entry = tk.Entry(
        contact_window,
        font=("Arial", 12),
        width=30
    )
    name_entry.pack(pady=5)

    # Phone number
    phone_label = tk.Label(
        contact_window,
        text="Phone Number",
        font=("Arial", 12),
        bg="#eaf2ff",
        fg="#1e3a8a"
    )
    phone_label.pack(pady=5)

    phone_entry = tk.Entry(
        contact_window,
        font=("Arial", 12),
        width=30
    )
    phone_entry.pack(pady=5)

    contacts_data = []
    selected_id = [None]

    # ---------------- PHONE VALIDATION ----------------

    def validate_phone(phone):

        if len(phone) != 10:
            return False

        if not phone.isdigit():
            return False

        return True

    # ---------------- CONTACT LIST ----------------

    contacts_listbox = tk.Listbox(
        contact_window,
        font=("Arial", 12),
        width=45,
        height=8,
        exportselection=False
    )
    contacts_listbox.pack(pady=10)

    # ---------------- SEARCH ENTRY ----------------

    search_entry = tk.Entry(
        contact_window,
        font=("Arial", 12),
        width=30
    )
    search_entry.pack(pady=5)

    # ---------------- VIEW CONTACTS ----------------

    def view_contacts():

        contacts_listbox.delete(0, tk.END)

        cursor.execute(
            """
            SELECT contact_id, name, phone_no
            FROM contacts
            WHERE user_id = ?
            """,
            (current_user_id,)
        )

        contacts_data.clear()
        contacts_data.extend(cursor.fetchall())

        for contact in contacts_data:

            contacts_listbox.insert(
                tk.END,
                f"{contact[1]} - {contact[2]}"
            )

    # ---------------- ADD CONTACT ----------------

    def add_contact():

        name = name_entry.get().strip()
        phone_no = phone_entry.get().strip()

        if name == "" or phone_no == "":
            messagebox.showerror(
                "Error",
                "Please fill in all fields"
            )
            return

        if not validate_phone(phone_no):
            messagebox.showerror(
                "Invalid Phone",
                "Phone number must contain exactly 10 digits"
            )
            return

        cursor.execute(
            """
            INSERT INTO contacts(user_id, name, phone_no)
            VALUES (?, ?, ?)
            """,
            (current_user_id, name, phone_no)
        )

        conn.commit()

        print("Contact added:", name, phone_no)

        messagebox.showinfo(
            "Success",
            "Contact added successfully!"
        )

        name_entry.delete(0, tk.END)
        phone_entry.delete(0, tk.END)

        view_contacts()

    add_button = tk.Button(
        contact_window,
        text="Add Contact",
        font=("Arial", 12, "bold"),
        bg="#1e3a8a",
        fg="white",
        width=20,
        command=add_contact
    )
    add_button.pack(pady=8)

    # ---------------- SEARCH CONTACT ----------------

    def search_contact():

        search_name = search_entry.get().strip()

        if search_name == "":
            messagebox.showerror(
                "Error",
                "Please enter a contact name"
            )
            return

        cursor.execute(
            """
            SELECT contact_id, name, phone_no
            FROM contacts
            WHERE user_id = ? AND name LIKE ?
            """,
            (current_user_id, "%" + search_name + "%")
        )

        contacts_data.clear()
        contacts_data.extend(cursor.fetchall())

        contacts_listbox.delete(0, tk.END)

        selected_id[0] = None

        name_entry.delete(0, tk.END)
        phone_entry.delete(0, tk.END)

        for contact in contacts_data:

            contacts_listbox.insert(
                tk.END,
                f"{contact[1]} - {contact[2]}"
            )

    search_button = tk.Button(
        contact_window,
        text="Search Contact",
        font=("Arial", 12, "bold"),
        bg="#1e3a8a",
        fg="white",
        width=20,
        command=search_contact
    )
    search_button.pack(pady=5)

    # ---------------- SELECT CONTACT ----------------

    def select_contact(event):

        selected_contact = contacts_listbox.curselection()

        if not selected_contact:
            return

        selected_index = selected_contact[0]

        contact = contacts_data[selected_index]

        selected_id[0] = contact[0]

        name_entry.delete(0, tk.END)
        name_entry.insert(0, contact[1])

        phone_entry.delete(0, tk.END)
        phone_entry.insert(0, contact[2])

    contacts_listbox.bind(
        "<<ListboxSelect>>",
        select_contact
    )

    # ---------------- UPDATE CONTACT ----------------

    def update_contact():

        if selected_id[0] is None:
            messagebox.showerror(
                "Error",
                "Please select a contact"
            )
            return

        contact_id = selected_id[0]

        new_name = name_entry.get().strip()
        new_phone = phone_entry.get().strip()

        if new_name == "" or new_phone == "":
            messagebox.showerror(
                "Error",
                "Please fill in all fields"
            )
            return

        if not validate_phone(new_phone):
            messagebox.showerror(
                "Invalid Phone",
                "Phone number must contain exactly 10 digits"
            )
            return

        # Get old contact details
        cursor.execute(
            """
            SELECT name, phone_no
            FROM contacts
            WHERE contact_id = ? AND user_id = ?
            """,
            (contact_id, current_user_id)
        )

        old_contact = cursor.fetchone()

        if old_contact is None:
            messagebox.showerror(
                "Error",
                "Contact not found"
            )
            return

        print("\n----- CONTACT UPDATE -----")
        print("Old contact name:", old_contact[0])
        print("Old phone number:", old_contact[1])

        # Update contact in database
        cursor.execute(
            """
            UPDATE contacts
            SET name = ?, phone_no = ?
            WHERE contact_id = ? AND user_id = ?
            """,
            (new_name, new_phone, contact_id, current_user_id)
        )

        if cursor.rowcount == 0:
            messagebox.showerror(
                "Error",
                "Contact was not updated"
            )
            return

        conn.commit()

        # Get updated contact details
        cursor.execute(
            """
            SELECT name, phone_no
            FROM contacts
            WHERE contact_id = ? AND user_id = ?
            """,
            (contact_id, current_user_id)
        )

        updated_contact = cursor.fetchone()

        if updated_contact is not None:
            print("Updated contact name:", updated_contact[0])
            print("Updated phone number:", updated_contact[1])

        print("--------------------------\n")

        # Refresh contact list
        view_contacts()

        # Clear entry fields
        name_entry.delete(0, tk.END)
        phone_entry.delete(0, tk.END)

        selected_id[0] = None
        contacts_listbox.selection_clear(0, tk.END)

        messagebox.showinfo(
            "Success",
            "Contact updated successfully!"
        )

    update_button = tk.Button(
        contact_window,
        text="Update Contact",
        font=("Arial", 12, "bold"),
        bg="green",
        fg="white",
        width=20,
        command=update_contact
    )
    update_button.pack(pady=8)

    # ---------------- DELETE CONTACT ----------------

    def delete_contact():

        selected_contact = contacts_listbox.curselection()

        if not selected_contact:
            messagebox.showerror(
                "Error",
                "Please select a contact"
            )
            return

        selected_index = selected_contact[0]
        contact_id = contacts_data[selected_index][0]

        confirm = messagebox.askyesno(
            "Confirm Delete",
            "Are you sure you want to delete this contact?"
        )

        if not confirm:
            return

        cursor.execute(
            """
            DELETE FROM contacts
            WHERE contact_id = ? AND user_id = ?
            """,
            (contact_id, current_user_id)
        )

        conn.commit()

        print("Deleted contact ID:", contact_id)

        messagebox.showinfo(
            "Success",
            "Contact deleted successfully!"
        )

        selected_id[0] = None

        name_entry.delete(0, tk.END)
        phone_entry.delete(0, tk.END)

        view_contacts()

    delete_button = tk.Button(
        contact_window,
        text="Delete Contact",
        font=("Arial", 12, "bold"),
        bg="red",
        fg="white",
        width=20,
        command=delete_contact
    )
    delete_button.pack(pady=8)

    # Show contacts when window opens
    view_contacts()


# ---------------- LOGIN SCREEN ----------------

def open_login_screen():

    global login_username_entry
    global login_password_entry

    login_window = tk.Toplevel(window)
    login_window.title("Login - Secure Contact Manager")
    login_window.geometry("500x400")
    login_window.configure(bg="#eaf2ff")

    heading = tk.Label(
        login_window,
        text="Welcome Back!",
        font=("Arial", 22, "bold"),
        bg="#eaf2ff",
        fg="#1e3a8a"
    )
    heading.pack(pady=25)

    username_label = tk.Label(
        login_window,
        text="Username",
        font=("Arial", 12),
        bg="#eaf2ff",
        fg="#1e3a8a"
    )
    username_label.pack()

    login_username_entry = tk.Entry(
        login_window,
        font=("Arial", 12),
        width=30
    )
    login_username_entry.pack(pady=5)

    password_label = tk.Label(
        login_window,
        text="Password",
        font=("Arial", 12),
        bg="#eaf2ff",
        fg="#1e3a8a"
    )
    password_label.pack()

    login_password_entry = tk.Entry(
        login_window,
        font=("Arial", 12),
        width=30,
        show="*"
    )
    login_password_entry.pack(pady=5)

    login_button = tk.Button(
        login_window,
        text="Login",
        font=("Arial", 12, "bold"),
        bg="#1e3a8a",
        fg="white",
        width=20,
        command=login_user
    )
    login_button.pack(pady=20)


login_screen_button = tk.Button(
    window,
    text="Already have an account? Login",
    font=("Arial", 10),
    command=open_login_screen
)
login_screen_button.pack(pady=10)


# ---------------- RUN APPLICATION ----------------

window.mainloop()

conn.close()
