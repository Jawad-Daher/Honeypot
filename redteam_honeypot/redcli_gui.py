#!/usr/bin/env python3
"""
HPT - Honeypot Detection Tool GUI
Graphical User Interface for Honeypot Detection Tool
"""
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import sys
import io
import re
from contextlib import redirect_stdout, redirect_stderr
import matplotlib
matplotlib.use('TkAgg')  # Use TkAgg backend
import matplotlib.pyplot as plt

# Import functions from redcli (without modifying it)
from redcli import run_scan, syn_scan, analyze_port, SCAPY_AVAILABLE

class HPTGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("HPT - Honeypot Detection Tool")
        self.root.geometry("900x700")
        self.root.configure(bg='#2b2b2b')
        
        # Variables
        self.target_ip = tk.StringVar()
        self.mode = tk.StringVar(value="full")
        self.ports_var = tk.StringVar()
        self.is_running = False
        
        self.setup_ui()
        
    def setup_ui(self):
        # Header Frame
        header_frame = tk.Frame(self.root, bg='#1e1e1e', height=100)
        header_frame.pack(fill=tk.X, padx=0, pady=0)
        header_frame.pack_propagate(False)
        
        title_label = tk.Label(
            header_frame,
            text="🔍 HPT - Honeypot Detection Tool",
            font=('Arial', 20, 'bold'),
            bg='#1e1e1e',
            fg='#ff4444'
        )
        title_label.pack(pady=20)
        
        subtitle_label = tk.Label(
            header_frame,
            text="Academic Project - Red Team Security Assessment",
            font=('Arial', 10),
            bg='#1e1e1e',
            fg='#aaaaaa'
        )
        subtitle_label.pack()
        
        # Main Container
        main_container = tk.Frame(self.root, bg='#2b2b2b')
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Input Frame
        input_frame = tk.LabelFrame(
            main_container,
            text="Target Configuration",
            font=('Arial', 11, 'bold'),
            bg='#3c3c3c',
            fg='white',
            padx=15,
            pady=15
        )
        input_frame.pack(fill=tk.X, pady=(0, 10))
        
        # Target IP
        ip_frame = tk.Frame(input_frame, bg='#3c3c3c')
        ip_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(
            ip_frame,
            text="Target IP:",
            font=('Arial', 10),
            bg='#3c3c3c',
            fg='white',
            width=12,
            anchor='w'
        ).pack(side=tk.LEFT)
        
        ip_entry = tk.Entry(
            ip_frame,
            textvariable=self.target_ip,
            font=('Arial', 10),
            bg='#4a4a4a',
            fg='white',
            insertbackground='white',
            width=30
        )
        ip_entry.pack(side=tk.LEFT, padx=5)
        
        # Mode Selection
        mode_frame = tk.Frame(input_frame, bg='#3c3c3c')
        mode_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(
            mode_frame,
            text="Scan Mode:",
            font=('Arial', 10),
            bg='#3c3c3c',
            fg='white',
            width=12,
            anchor='w'
        ).pack(side=tk.LEFT)
        
        mode_full = tk.Radiobutton(
            mode_frame,
            text="Full Analysis",
            variable=self.mode,
            value="full",
            font=('Arial', 10),
            bg='#3c3c3c',
            fg='white',
            selectcolor='#2b2b2b',
            activebackground='#3c3c3c',
            activeforeground='white'
        )
        mode_full.pack(side=tk.LEFT, padx=10)
        
        mode_scan = tk.Radiobutton(
            mode_frame,
            text="Quick Scan",
            variable=self.mode,
            value="scan",
            font=('Arial', 10),
            bg='#3c3c3c',
            fg='white',
            selectcolor='#2b2b2b',
            activebackground='#3c3c3c',
            activeforeground='white'
        )
        mode_scan.pack(side=tk.LEFT, padx=10)
        
        mode_half = tk.Radiobutton(
            mode_frame,
            text="SYN Scan",
            variable=self.mode,
            value="half",
            font=('Arial', 10),
            bg='#3c3c3c',
            fg='white',
            selectcolor='#2b2b2b',
            activebackground='#3c3c3c',
            activeforeground='white'
        )
        mode_half.pack(side=tk.LEFT, padx=10)
        
        if not SCAPY_AVAILABLE:
            mode_half.config(state=tk.DISABLED)
            tk.Label(
                mode_frame,
                text="(scapy required)",
                font=('Arial', 8),
                bg='#3c3c3c',
                fg='#ff6666'
            ).pack(side=tk.LEFT, padx=5)
        
        # Ports (optional)
        ports_frame = tk.Frame(input_frame, bg='#3c3c3c')
        ports_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(
            ports_frame,
            text="Ports (optional):",
            font=('Arial', 10),
            bg='#3c3c3c',
            fg='white',
            width=12,
            anchor='w'
        ).pack(side=tk.LEFT)
        
        ports_entry = tk.Entry(
            ports_frame,
            textvariable=self.ports_var,
            font=('Arial', 10),
            bg='#4a4a4a',
            fg='white',
            insertbackground='white',
            width=30
        )
        ports_entry.pack(side=tk.LEFT, padx=5)
        
        tk.Label(
            ports_frame,
            text="e.g., 22 80 443",
            font=('Arial', 8),
            bg='#3c3c3c',
            fg='#888888'
        ).pack(side=tk.LEFT, padx=5)
        
        # Control Buttons
        button_frame = tk.Frame(input_frame, bg='#3c3c3c')
        button_frame.pack(fill=tk.X, pady=(10, 0))
        
        self.start_button = tk.Button(
            button_frame,
            text="▶ Start Analysis",
            font=('Arial', 11, 'bold'),
            bg='#4CAF50',
            fg='white',
            activebackground='#45a049',
            activeforeground='white',
            cursor='hand2',
            command=self.start_analysis,
            padx=20,
            pady=8
        )
        self.start_button.pack(side=tk.LEFT, padx=5)
        
        self.clear_button = tk.Button(
            button_frame,
            text="🗑 Clear",
            font=('Arial', 10),
            bg='#666666',
            fg='white',
            activebackground='#555555',
            activeforeground='white',
            cursor='hand2',
            command=self.clear_output,
            padx=15,
            pady=8
        )
        self.clear_button.pack(side=tk.LEFT, padx=5)
        
        # Output Frame
        output_frame = tk.LabelFrame(
            main_container,
            text="Analysis Results",
            font=('Arial', 11, 'bold'),
            bg='#3c3c3c',
            fg='white',
            padx=10,
            pady=10
        )
        output_frame.pack(fill=tk.BOTH, expand=True)
        
        # Text output with scrollbar
        self.output_text = scrolledtext.ScrolledText(
            output_frame,
            font=('Consolas', 9),
            bg='#1e1e1e',
            fg='#00ff00',
            insertbackground='white',
            wrap=tk.WORD,
            padx=10,
            pady=10
        )
        self.output_text.pack(fill=tk.BOTH, expand=True)
        
        # Status Bar
        status_frame = tk.Frame(self.root, bg='#1e1e1e', height=30)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM)
        status_frame.pack_propagate(False)
        
        self.status_label = tk.Label(
            status_frame,
            text="Ready",
            font=('Arial', 9),
            bg='#1e1e1e',
            fg='#888888',
            anchor='w',
            padx=10
        )
        self.status_label.pack(fill=tk.X)
        
        # Initial message
        self.append_output("Welcome to HPT - Honeypot Detection Tool\n")
        self.append_output("=" * 60 + "\n")
        self.append_output("Enter target IP and select mode to begin analysis.\n\n")
        
    def strip_ansi(self, text):
        """Remove ANSI color codes from text"""
        ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
        return ansi_escape.sub('', text)
        
    def append_output(self, text):
        """Append text to output area"""
        # Strip ANSI color codes for cleaner display
        clean_text = self.strip_ansi(text)
        self.output_text.insert(tk.END, clean_text)
        self.output_text.see(tk.END)
        self.root.update_idletasks()
        
    def clear_output(self):
        """Clear output area"""
        self.output_text.delete(1.0, tk.END)
        self.status_label.config(text="Output cleared")
        
    def update_status(self, text):
        """Update status bar"""
        self.status_label.config(text=text)
        self.root.update_idletasks()
        
    def validate_input(self):
        """Validate user input"""
        ip = self.target_ip.get().strip()
        if not ip:
            messagebox.showerror("Error", "Please enter a target IP address")
            return False
        return True
        
    def start_analysis(self):
        """Start analysis in a separate thread"""
        if not self.validate_input():
            return
            
        if self.is_running:
            messagebox.showwarning("Warning", "Analysis is already running")
            return
            
        self.is_running = True
        self.start_button.config(state=tk.DISABLED, text="⏳ Running...")
        self.clear_output()
        
        # Start analysis in background thread
        thread = threading.Thread(target=self.run_analysis, daemon=True)
        thread.start()
        
    def run_analysis(self):
        """Run the actual analysis (runs in background thread)"""
        try:
            target_ip = self.target_ip.get().strip()
            mode = self.mode.get()
            
            self.append_output(f"Starting analysis for: {target_ip}\n")
            self.append_output(f"Mode: {mode.upper()}\n")
            self.append_output("=" * 60 + "\n\n")
            
            if mode == "scan":
                self.update_status("Running Full TCP scan...")
                f = io.StringIO()
                try:
                    with redirect_stdout(f), redirect_stderr(f):
                        open_ports = run_scan(target_ip)
                    output = f.getvalue()
                    self.append_output(output)
                    self.append_output(f"\nScan complete. Found {len(open_ports)} open ports.\n")
                except Exception as e:
                    self.append_output(f"Error during scan: {str(e)}\n")
                self.update_status("Scan complete")
                
            elif mode == "half":
                self.update_status("Running SYN scan...")
                f = io.StringIO()
                try:
                    with redirect_stdout(f), redirect_stderr(f):
                        open_ports = syn_scan(target_ip)
                    output = f.getvalue()
                    self.append_output(output)
                    self.append_output(f"\nSYN scan complete. Found {len(open_ports)} open ports.\n")
                except Exception as e:
                    self.append_output(f"Error during SYN scan: {str(e)}\n")
                self.update_status("SYN scan complete")
                
            else:  # full mode
                ports_str = self.ports_var.get().strip()
                if ports_str:
                    try:
                        selected_ports = [int(p) for p in ports_str.split()]
                        self.append_output(f"Analyzing specified ports: {selected_ports}\n\n")
                    except ValueError:
                        self.append_output("Invalid ports format. Scanning default ports...\n\n")
                        open_ports = run_scan(target_ip)
                        selected_ports = open_ports
                else:
                    self.update_status("Scanning ports...")
                    f = io.StringIO()
                    try:
                        with redirect_stdout(f), redirect_stderr(f):
                            open_ports = run_scan(target_ip)
                        output = f.getvalue()
                        self.append_output(output)
                        self.append_output(f"\nOpen ports found: {open_ports}\n")
                    except Exception as e:
                        self.append_output(f"Error during scan: {str(e)}\n")
                        open_ports = []
                    self.append_output("Analyzing all open ports...\n\n")
                    selected_ports = open_ports
                
                results = []
                for i, port in enumerate(selected_ports):
                    self.update_status(f"Analyzing port {port} ({i+1}/{len(selected_ports)})...")
                    self.append_output(f"[🔍] Analyzing Port {port}\n")
                    self.append_output("-" * 60 + "\n")
                    
                    # Capture stdout from analyze_port
                    f = io.StringIO()
                    verdict = None
                    try:
                        with redirect_stdout(f), redirect_stderr(f):
                            verdict = analyze_port(target_ip, port)
                        output = f.getvalue()
                        self.append_output(output)
                        self.append_output("\n")
                    except Exception as e:
                        verdict = "❌ Error during analysis"
                        self.append_output(f"Error analyzing port {port}: {str(e)}\n")
                        self.append_output("\n")
                    
                    if verdict:
                        results.append((port, verdict))
                
                # Summary
                self.append_output("\n" + "=" * 60 + "\n")
                self.append_output("=== Summary Dashboard ===\n")
                self.append_output(f"{'Port':<10}{'Verdict'}\n")
                self.append_output("-" * 60 + "\n")
                for port, verdict in results:
                    self.append_output(f"{port:<10}{verdict}\n")
                self.append_output("-" * 60 + "\n")
                self.update_status("Analysis complete")
                
        except Exception as e:
            self.append_output(f"\n❌ Error: {str(e)}\n")
            self.update_status(f"Error: {str(e)}")
            messagebox.showerror("Error", f"An error occurred:\n{str(e)}")
        finally:
            self.is_running = False
            self.start_button.config(state=tk.NORMAL, text="▶ Start Analysis")
            plt.close('all')  # Close any matplotlib windows

def main():
    root = tk.Tk()
    app = HPTGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()

