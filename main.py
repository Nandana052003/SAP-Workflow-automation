import tkinter as tk
from tkinter import messagebox, simpledialog, scrolledtext, ttk, filedialog
import threading
import os
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, InvalidToken
import base64
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
import platform
import subprocess
import csv
import json
from email.header import Header
import chromedriver_autoinstaller

try:
    from selenium import webdriver
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.chrome.options import Options
    SELENIUM_AVAILABLE = True
except ImportError:
    SELENIUM_AVAILABLE = False

CRED_FILE = 'sap_creds.enc'
EMAIL_CRED_FILE = 'email_creds.enc'
TCODE_FILE = 'tcodes.json'
SALT = b'sapgui_salt_2024'  # Should be random in production
EMAIL_SALT = b'email_salt_2024'

SCREENSHOT_DIR = 'screenshots'

# Example TCode list
TCODE_LIST = [
    {"code": "ST06", "name": "Operating System Monitor"},
    {"code": "SE11", "name": "Data Dictionary"},
    {"code": "ME21N", "name": "Create Purchase Order"},
    {"code": "FB03", "name": "Display Document"},
    {"code": "SU01", "name": "User Maintenance"},
    {"code": "SM37", "name": "Job Monitoring"},
    {"code": "MM03", "name": "Display Material"},
    {"code": "VA01", "name": "Create Sales Order"},
    {"code": "FBL1N", "name": "Vendor Line Item Display"},
    {"code": "SE80", "name": "Object Navigator"},
    # ... add more as needed
]

def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

def save_credentials(url, username, password, parent):
    master_password = simpledialog.askstring('Master Password', 'Enter a master password to encrypt credentials:', show='*', parent=parent)
    if not master_password:
        return
    key = derive_key(master_password, SALT)
    f = Fernet(key)
    data = f"{url}\n{username}\n{password}"
    token = f.encrypt(data.encode())
    with open(CRED_FILE, 'wb') as file:
        file.write(token)
    messagebox.showinfo('Saved', 'Credentials saved securely!', parent=parent)

def load_credentials(url_entry, username_entry, password_entry, parent):
    if not os.path.exists(CRED_FILE):
        messagebox.showerror('Error', 'No saved credentials found.', parent=parent)
        return
    master_password = simpledialog.askstring('Master Password', 'Enter the master password to decrypt credentials:', show='*', parent=parent)
    if not master_password:
        return
    key = derive_key(master_password, SALT)
    f = Fernet(key)
    try:
        with open(CRED_FILE, 'rb') as file:
            token = file.read()
        data = f.decrypt(token).decode()
        url, username, password = data.split('\n', 2)
        url_entry.delete(0, tk.END)
        url_entry.insert(0, url)
        username_entry.delete(0, tk.END)
        username_entry.insert(0, username)
        password_entry.delete(0, tk.END)
        password_entry.insert(0, password)
        messagebox.showinfo('Loaded', 'Credentials loaded!', parent=parent)
    except (InvalidToken, ValueError):
        messagebox.showerror('Error', 'Invalid master password or corrupted file.', parent=parent)

def save_email_credentials(sender, app_password, recipient, parent):
    master_password = simpledialog.askstring('Master Password', 'Enter a master password to encrypt email credentials:', show='*', parent=parent)
    if not master_password:
        return
    key = derive_key(master_password, EMAIL_SALT)
    f = Fernet(key)
    data = f"{sender}\n{app_password}\n{recipient}"
    token = f.encrypt(data.encode())
    with open(EMAIL_CRED_FILE, 'wb') as file:
        file.write(token)
    messagebox.showinfo('Saved', 'Email credentials saved securely!', parent=parent)

def load_email_credentials(sender_entry, app_password_entry, recipient_entry, parent):
    if not os.path.exists(EMAIL_CRED_FILE):
        messagebox.showerror('Error', 'No saved email credentials found.', parent=parent)
        return
    master_password = simpledialog.askstring('Master Password', 'Enter the master password to decrypt email credentials:', show='*', parent=parent)
    if not master_password:
        return
    key = derive_key(master_password, EMAIL_SALT)
    f = Fernet(key)
    try:
        with open(EMAIL_CRED_FILE, 'rb') as file:
            token = file.read()
        data = f.decrypt(token).decode()
        sender, app_password, recipient = data.split('\n', 2)
        sender_entry.delete(0, tk.END)
        sender_entry.insert(0, sender)
        app_password_entry.delete(0, tk.END)
        app_password_entry.insert(0, app_password)
        recipient_entry.delete(0, tk.END)
        recipient_entry.insert(0, recipient)
        messagebox.showinfo('Loaded', 'Email credentials loaded!', parent=parent)
    except (InvalidToken, ValueError):
        messagebox.showerror('Error', 'Invalid master password or corrupted file.', parent=parent)

def send_email_with_screenshot(sender, app_password, recipient, subject, message, status_label):
    try:
        msg = MIMEMultipart()
        msg['From'] = sender
        msg['To'] = recipient
        msg['Subject'] = subject
        
        # Debug: Print the email headers to verify subject is set
        print(f"DEBUG: Email headers in automation - From: {msg['From']}, To: {msg['To']}, Subject: {msg['Subject']}")
        
        msg.attach(MIMEText(message, 'plain'))
        # Attach screenshot
        with open(SCREENSHOT_FILE, 'rb') as f:
            part = MIMEBase('application', 'octet-stream')
            part.set_payload(f.read())
            encoders.encode_base64(part)
            part.add_header('Content-Disposition', f'attachment; filename={SCREENSHOT_FILE}')
            msg.attach(part)
        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(sender, app_password)
        server.send_message(msg)
        server.quit()
        status_label.config(text='Email sent successfully!', fg='green')
    except Exception as e:
        status_label.config(text=f'Failed to send email: {e}', fg='red')

def login_to_sap(url, username, password, tcode, status_label, wait_for_filesystem_table=False, headless=False, keep_browser_open=False):
    if not SELENIUM_AVAILABLE:
        status_label.config(text='Selenium not installed. Please run: pip install selenium', fg='red')
        return None
    driver = None
    try:
        chromedriver_autoinstaller.install()
        chrome_options = Options()
        chrome_options.add_argument('--ignore-certificate-errors')
        chrome_options.add_argument('--ignore-ssl-errors')
        # headless mode removed for debugging
        # if headless:
        #     chrome_options.add_argument('--headless')
        #     chrome_options.add_argument('--window-size=1920,1080')
        print('Launching ChromeDriver...')
        driver = webdriver.Chrome(options=chrome_options)
        print('Navigating to URL:', url)
        driver.get(url)
        status_label.config(text='Opened SAP login page...', fg='blue')
        WebDriverWait(driver, 20).until(
            EC.presence_of_element_located((By.NAME, 'sap-user'))
        )
        print('Found username field')
        driver.find_element(By.NAME, 'sap-user').send_keys(username)
        driver.find_element(By.NAME, 'sap-password').send_keys(password)
        driver.find_element(By.NAME, 'sap-password').send_keys(Keys.RETURN)
        status_label.config(text='Login attempted. Waiting for SAP Easy Access...', fg='blue')
        # Debug: Print page source after login
        print('--- PAGE SOURCE AFTER LOGIN ---')
        print(driver.page_source[:2000])  # Print first 2000 chars for brevity
        print('--- END PAGE SOURCE ---')
        try:
            menu_input = WebDriverWait(driver, 30).until(
                EC.presence_of_element_located((By.XPATH, "//input[@aria-label='Menu' or @title='Menu' or @type='text']"))
            )
            print('Found menu input')
        except Exception as e:
            print('Menu input not found in main page, trying iframes...')
            iframes = driver.find_elements(By.TAG_NAME, 'iframe')
            print(f'Found {len(iframes)} iframes')
            if iframes:
                driver.switch_to.frame(iframes[0])
                try:
                    menu_input = WebDriverWait(driver, 30).until(
                        EC.presence_of_element_located((By.XPATH, "//input[@aria-label='Menu' or @title='Menu' or @type='text']"))
                    )
                    print('Found menu input in iframe')
                except Exception as e2:
                    print('Menu input not found in iframe:', e2)
                    status_label.config(text='Menu input not found.', fg='red')
                    if not keep_browser_open:
                        driver.quit()
                    return None
            else:
                status_label.config(text='Menu input not found.', fg='red')
                if not keep_browser_open:
                    driver.quit()
                return None
        menu_input.clear()
        menu_input.send_keys(tcode)
        menu_input.send_keys(Keys.RETURN)
        status_label.config(text=f'TCode {tcode} entered and executed. Waiting for Filesystem node...', fg='blue')
        filesystem_node = WebDriverWait(driver, 30).until(
            EC.element_to_be_clickable((By.XPATH, "//span[contains(text(), 'Filesystem')]"))
        )
        print('Found Filesystem node')
        driver.execute_script("arguments[0].scrollIntoView();", filesystem_node)
        filesystem_node.click()
        status_label.config(text=f"Clicked 'Filesystem' node. Waiting for Filesystem table...", fg='blue')
        if wait_for_filesystem_table:
            try:
                WebDriverWait(driver, 30).until(
                    EC.presence_of_element_located((By.XPATH, "//th[contains(., 'File System Name')]")
                ))
                status_label.config(text=f"Filesystem table detected. Taking screenshot...", fg='blue')
                screenshot_file = os.path.join(SCREENSHOT_DIR, f'screenshot_{tcode}.png')
                driver.save_screenshot(screenshot_file)
                status_label.config(text=f"Screenshot saved as {screenshot_file}.", fg='green')
                check_backup_and_alert(driver)
            except Exception as e:
                print('Error waiting for Filesystem table:', e)
                status_label.config(text=f"Could not detect Filesystem table: {e}", fg='orange')
        if not keep_browser_open:
            driver.quit()
        return driver
    except Exception as e:
        print('Navigation error:', e)
        status_label.config(text=f'Login OK, but could not complete navigation: {e}', fg='orange')
        if driver and not keep_browser_open:
            driver.quit()
        return None

def automate_multiple_tcodes(url, username, password, tcodes, sender, app_password, recipient, subject, message, status_label, headless, keep_browser_open):
    status_label.config(text='Starting full automation for multiple TCodes...', fg='blue')
    screenshots = []
    if not SELENIUM_AVAILABLE:
        status_label.config(text='Selenium not installed. Please run: pip install selenium', fg='red')
        return
    if not os.path.exists(SCREENSHOT_DIR):
        os.makedirs(SCREENSHOT_DIR)
    driver = None
    try:
        chromedriver_autoinstaller.install()
        chrome_options = Options()
        chrome_options.add_argument('--ignore-certificate-errors')
        chrome_options.add_argument('--ignore-ssl-errors')
        # headless mode removed for debugging
        # if headless:
        #     chrome_options.add_argument('--headless')
        #     chrome_options.add_argument('--window-size=1920,1080')
        print('Launching ChromeDriver for automation...')
        driver = webdriver.Chrome(options=chrome_options)
        driver.get(url)
        status_label.config(text='Opened SAP login page...', fg='blue')
        WebDriverWait(driver, 20).until(
            EC.presence_of_element_located((By.NAME, 'sap-user'))
        )
        driver.find_element(By.NAME, 'sap-user').send_keys(username)
        driver.find_element(By.NAME, 'sap-password').send_keys(password)
        driver.find_element(By.NAME, 'sap-password').send_keys(Keys.RETURN)
        status_label.config(text='Login attempted. Waiting for SAP Easy Access...'