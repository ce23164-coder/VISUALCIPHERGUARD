"""
VisualCipherGuard - Tkinter Version (Enhanced UI)
Interactive encryption visualization with modern, polished interface
"""

import tkinter as tk
from tkinter import scrolledtext, messagebox, ttk, filedialog, simpledialog
import numpy as np
import pandas as pd
from typing import List, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import time
import os
import json
import pickle
try:
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False
try:
    from PIL import Image, ImageDraw, ImageFont
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

class AnimationState(Enum):
    IDLE = "idle"
    GENERATING = "generating"
    ENCRYPTING = "encrypting"
    OBFUSCATING = "obfuscating"
    ANALYZING = "analyzing"
    COMPLETE = "complete"

@dataclass
class DataBlock:
    id: int
    value: int
    encrypted_value: int = 0
    status: str = "Allow"
    source_ip: str = "192.168.1.0"
    username: str = "User_000"
    x: float = 0.0
    y: float = 0.0
    target_x: float = 0.0
    target_y: float = 0.0
    color: str = "green"
    is_encrypted: bool = False
    grid_row: int = -1
    grid_col: int = -1

class ModernButton(tk.Button):
    """Enhanced button with hover effects and tooltips."""
    def __init__(self, parent, **kwargs):
        self.tooltip_text = kwargs.pop('tooltip', '')
        self.default_bg = kwargs.pop('bg', '#2d2d2d')
        self.hover_bg = kwargs.pop('hover_bg', '#3d3d3d')
        self.active_bg = kwargs.pop('active_bg', '#4d4d4d')
        
        super().__init__(parent, **kwargs)
        self.config(bg=self.default_bg, relief=tk.FLAT, cursor='hand2',
                   activebackground=self.active_bg, activeforeground='white',
                   borderwidth=0, highlightthickness=0)
        
        self.bind('<Enter>', self._on_enter)
        self.bind('<Leave>', self._on_leave)
        self.tooltip = None
    
    def _on_enter(self, event):
        self.config(bg=self.hover_bg)
        if self.tooltip_text:
            self._show_tooltip(event)
    
    def _on_leave(self, event):
        self.config(bg=self.default_bg)
        self._hide_tooltip()
    
    def _show_tooltip(self, event):
        if self.tooltip:
            return
        x, y, _, _ = self.bbox("insert") if hasattr(self, 'bbox') else (0, 0, 0, 0)
        x += event.x + 20
        y += event.y + 20
        self.tooltip = tk.Toplevel(self)
        self.tooltip.wm_overrideredirect(True)
        self.tooltip.wm_geometry(f"+{x}+{y}")
        label = tk.Label(self.tooltip, text=self.tooltip_text,
                        bg='#ffff00', fg='#000000', font=('Arial', 9),
                        relief=tk.SOLID, borderwidth=1, padx=5, pady=2)
        label.pack()
    
    def _hide_tooltip(self):
        if self.tooltip:
            self.tooltip.destroy()
            self.tooltip = None

class SimulationCanvas(tk.Canvas):
    """Enhanced canvas with improved visuals and performance."""
    def __init__(self, parent, width=900, height=550):
        super().__init__(parent, width=width, height=height, 
                        bg="#0a0a1a", highlightthickness=0, 
                        highlightbackground="#2a2a3a")
        self.canvas_width = width
        self.canvas_height = height
        
        self.current_state = AnimationState.IDLE
        self.animation_progress = 0.0
        self.data_blocks: List[DataBlock] = []
        self.encryption_keys: List[int] = []
        self.original_data: Optional[pd.DataFrame] = None
        
        self.block_size = 20
        self.block_spacing = 5
        self.margin = 50
        
        # Enhanced color scheme with gradients
        self.colors = {
            'allow': '#00ff88',      # Emerald green
            'deny': '#ffaa00',        # Orange
            'flagged': '#ff4444',     # Red
            'encrypted': '#aa44ff',    # Purple
            'key': '#888888',         # Gray
            'grid': '#2a2a4a',         # Dark blue grid
            'text': '#ffffff',         # White
            'bg_dark': '#0a0a1a',     # Very dark blue
            'bg_medium': '#1a1a2a',    # Medium dark
            'accent': '#00aaff'        # Blue accent
        }
        
        self.phase_step = 0
        self.blocks_to_show = 0
        
        self.threat_bin_x = self.canvas_width - 150
        self.safe_bin_x = self.canvas_width - 150
        self.threat_bin_y = 100
        self.safe_bin_y = 300
        
        self.animation_running = False
        
        # Mouse tracking for Hex/Binary Inspector
        self.bind("<Motion>", self._on_mouse_move)
        self.bind("<Enter>", self._on_mouse_move)
        self.bind("<Leave>", lambda e: self._on_mouse_leave())
        self.hovered_block: Optional[DataBlock] = None
        
        # Performance benchmark results
        self.benchmark_results: Optional[dict] = None
    
    def start_generation(self, num_blocks=100):
        """Start data generation animation."""
        self.current_state = AnimationState.GENERATING
        self.animation_progress = 0.0
        self.phase_step = 0
        self.blocks_to_show = 0
        self.data_blocks.clear()
        self.delete("all")
        
        np.random.seed(42)
        statuses = np.random.choice(['Allow', 'Deny', 'Flagged'], 
                                   size=num_blocks, 
                                   p=[0.7, 0.25, 0.05])
        payloads = np.random.randint(0, 10001, size=num_blocks)
        
        # Generate IPs and usernames
        ip_octets = np.random.randint(1, 255, size=num_blocks)
        source_ips = [f"192.168.1.{octet}" for octet in ip_octets]
        user_ids = np.random.randint(100, 999, size=num_blocks)
        usernames = [f"User_{user_id}" for user_id in user_ids]
        
        self.source_ips = source_ips
        self.usernames = usernames
        
        for i in range(num_blocks):
            block = DataBlock(
                id=i,
                value=int(payloads[i]),
                status=statuses[i],
                source_ip=source_ips[i],
                username=usernames[i]
            )
            
            if block.status == 'Allow':
                block.color = self.colors['allow']
            elif block.status == 'Deny':
                block.color = self.colors['deny']
            else:
                block.color = self.colors['flagged']
            
            block.x = -self.block_size
            block.y = self.canvas_height // 2
            block.target_x = self.margin + (i % 20) * (self.block_size + self.block_spacing)
            block.target_y = self.margin + (i // 20) * (self.block_size + self.block_spacing)
            
            self.data_blocks.append(block)
        
        self.original_data = pd.DataFrame({
            'Payload_Size': payloads,
            'Status': statuses,
            'Source_IP': source_ips,
            'Username': usernames
        })
        
        self.animation_running = True
        self._animate()
    
    def start_encryption(self):
        """Start vectorized XOR encryption animation."""
        if not self.data_blocks:
            return
        
        self.current_state = AnimationState.ENCRYPTING
        self.animation_progress = 0.0
        self.phase_step = 0
        
        payload_array = np.array([block.value for block in self.data_blocks])
        self.encryption_keys = np.random.randint(1, 2**31, size=len(self.data_blocks))
        
        # PERFORMANCE BENCHMARK: Compare loop vs vectorized
        start_time = time.perf_counter()
        loop_encrypted = []
        for i in range(len(payload_array)):
            loop_encrypted.append(payload_array[i] ^ self.encryption_keys[i])
        loop_time = (time.perf_counter() - start_time) * 1000
        
        start_time = time.perf_counter()
        encrypted_values = np.bitwise_xor(payload_array, self.encryption_keys)
        numpy_time = (time.perf_counter() - start_time) * 1000
        
        speedup = loop_time / numpy_time if numpy_time > 0 else float('inf')
        
        self.benchmark_results = {
            'loop_time': loop_time,
            'numpy_time': numpy_time,
            'speedup': speedup
        }
        
        for i, block in enumerate(self.data_blocks):
            block.encrypted_value = int(encrypted_values[i])
            block.target_y = block.y
            block.is_encrypted = False
        
        self.animation_running = True
        self._animate()
    
    def start_obfuscation(self):
        """Start matrix obfuscation animation."""
        if not self.data_blocks:
            return
        
        self.current_state = AnimationState.OBFUSCATING
        self.animation_progress = 0.0
        self.phase_step = 0
        
        num_blocks = len(self.data_blocks)
        grid_size = int(np.sqrt(num_blocks))
        
        grid_center_x = self.canvas_width // 2
        grid_center_y = self.canvas_height // 2
        grid_width = grid_size * (self.block_size + self.block_spacing)
        start_x = grid_center_x - grid_width // 2
        start_y = grid_center_y - grid_width // 2
        
        for i, block in enumerate(self.data_blocks):
            row = i // grid_size
            col = i % grid_size
            block.grid_row = row
            block.grid_col = col
            block.target_x = start_x + col * (self.block_size + self.block_spacing)
            block.target_y = start_y + row * (self.block_size + self.block_spacing)
        
        self.animation_running = True
        self._animate()
    
    def start_analysis(self):
        """Start threat analysis animation."""
        if not self.data_blocks:
            return
        
        self.current_state = AnimationState.ANALYZING
        self.animation_progress = 0.0
        self.phase_step = 0
        
        for block in self.data_blocks:
            if block.status == 'Flagged':
                block.target_x = self.threat_bin_x
                block.target_y = self.threat_bin_y + (self.phase_step * (self.block_size + 2))
                block.color = self.colors['flagged']
            else:
                block.target_x = self.safe_bin_x
                block.target_y = self.safe_bin_y + (self.phase_step * (self.block_size + 2))
                if block.status == 'Allow':
                    block.color = self.colors['allow']
                else:
                    block.color = self.colors['deny']
            self.phase_step += 1
        
        self.phase_step = 0
        self.animation_running = True
        self._animate()
    
    def _on_mouse_move(self, event):
        """Handle mouse movement for Hex/Binary Inspector."""
        if not self.data_blocks:
            return
        
        mouse_x = event.x
        mouse_y = event.y
        
        old_hovered = self.hovered_block
        self.hovered_block = None
        
        for block in self.data_blocks:
            if (block.x <= mouse_x <= block.x + self.block_size and
                block.y <= mouse_y <= block.y + self.block_size):
                self.hovered_block = block
                break
        
        if self.hovered_block != old_hovered:
            if hasattr(self, 'app') and hasattr(self.app, 'update_memory_view'):
                if self.hovered_block:
                    self.app.update_memory_view(self.hovered_block)
                else:
                    self.app.update_memory_view(None)
            self._draw()
    
    def _on_mouse_leave(self):
        """Handle mouse leaving canvas."""
        if self.hovered_block:
            self.hovered_block = None
            if hasattr(self, 'app') and hasattr(self.app, 'update_memory_view'):
                self.app.update_memory_view(None)
            self._draw()
    
    def _animate(self):
        """Animation loop with smooth interpolation."""
        if not self.animation_running:
            return
        
        self.animation_progress += self.animation_speed
        
        if self.current_state == AnimationState.GENERATING:
            blocks_to_show = int(self.animation_progress * len(self.data_blocks))
            if blocks_to_show > self.blocks_to_show:
                self.blocks_to_show = blocks_to_show
            
            for i, block in enumerate(self.data_blocks[:self.blocks_to_show]):
                t = min(1.0, (i + 1) / max(1, self.blocks_to_show))
                ease_t = t * t * (3.0 - 2.0 * t)
                block.x = -self.block_size + (block.target_x + self.block_size) * ease_t
                block.y = block.target_y
            
            if self.animation_progress >= 1.0:
                self.animation_running = False
                self.current_state = AnimationState.COMPLETE
        
        elif self.current_state == AnimationState.ENCRYPTING:
            if 0.3 <= self.animation_progress < 0.7:
                merge_progress = (self.animation_progress - 0.3) / 0.4
                for block in self.data_blocks:
                    if merge_progress > 0.5 and not block.is_encrypted:
                        block.is_encrypted = True
                        block.color = self.colors['encrypted']
            else:
                for block in self.data_blocks:
                    block.is_encrypted = True
                    block.color = self.colors['encrypted']
            
            if self.animation_progress >= 1.0:
                self.animation_running = False
                self.current_state = AnimationState.COMPLETE
                if hasattr(self, 'app') and hasattr(self.app, '_update_status'):
                    self.app._update_status("Encryption complete", f"Progress: 100%")
                    self.app.progress_var.set(100)
                    self.app.progress_label.config(text="100%")
                    # Update performance view after encryption
                    if hasattr(self.app, 'update_performance_view'):
                        self.app.update_performance_view()
        
        elif self.current_state == AnimationState.OBFUSCATING:
            if self.animation_progress < 0.5:
                reshape_progress = self.animation_progress / 0.5
                for block in self.data_blocks:
                    ease_t = reshape_progress * reshape_progress * (3.0 - 2.0 * reshape_progress)
                    block.x += (block.target_x - block.x) * 0.1 * ease_t
                    block.y += (block.target_y - block.y) * 0.1 * ease_t
            else:
                transpose_progress = (self.animation_progress - 0.5) / 0.5
                grid_size = int(np.sqrt(len(self.data_blocks)))
                
                for block in self.data_blocks:
                    transposed_col = block.grid_row
                    transposed_row = block.grid_col
                    
                    grid_center_x = self.canvas_width // 2
                    grid_center_y = self.canvas_height // 2
                    grid_width = grid_size * (self.block_size + self.block_spacing)
                    start_x = grid_center_x - grid_width // 2
                    start_y = grid_center_y - grid_width // 2
                    
                    final_x = start_x + transposed_col * (self.block_size + self.block_spacing)
                    final_y = start_y + transposed_row * (self.block_size + self.block_spacing)
                    
                    ease_t = transpose_progress * transpose_progress
                    block.x += (final_x - block.x) * 0.15
                    block.y += (final_y - block.y) * 0.15
            
            if self.animation_progress >= 1.0:
                self.animation_running = False
                self.current_state = AnimationState.COMPLETE
                if hasattr(self, 'app') and hasattr(self.app, '_update_status'):
                    self.app._update_status("Obfuscation complete", f"Progress: 100%")
                    self.app.progress_var.set(100)
                    self.app.progress_label.config(text="100%")
        
        elif self.current_state == AnimationState.ANALYZING:
            for i, block in enumerate(self.data_blocks):
                delay = i * 0.01
                if self.animation_progress > delay:
                    progress = min(1.0, (self.animation_progress - delay) / 0.5)
                    ease_t = progress * progress * (3.0 - 2.0 * progress)
                    block.x += (block.target_x - block.x) * 0.2
                    block.y += (block.target_y - block.y) * 0.2
            
            if self.animation_progress >= 1.5:
                self.animation_running = False
                self.current_state = AnimationState.COMPLETE
                if hasattr(self, 'app') and hasattr(self.app, '_update_status'):
                    self.app._update_status("Analysis complete", f"Progress: 100%")
                    self.app.progress_var.set(100)
                    self.app.progress_label.config(text="100%")
        
        # Update progress bar
        if hasattr(self, 'app') and hasattr(self.app, 'progress_var'):
            progress_percent = min(100, int(self.animation_progress * 100))
            self.app.progress_var.set(progress_percent)
            self.app.progress_label.config(text=f"{progress_percent}%")
        
        self._draw()
        
        if self.animation_running:
            self.after(16, self._animate)
    
    def _draw(self):
        """Enhanced drawing with better visuals."""
        self.delete("all")
        
        # Draw subtle background grid
        for x in range(0, self.canvas_width, 50):
            self.create_line(x, 0, x, self.canvas_height, 
                           fill=self.colors['grid'], dash=(5, 5), width=1)
        for y in range(0, self.canvas_height, 50):
            self.create_line(0, y, self.canvas_width, y, 
                           fill=self.colors['grid'], dash=(5, 5), width=1)
        
        # Draw based on state
        if self.current_state == AnimationState.GENERATING:
            for block in self.data_blocks[:self.blocks_to_show]:
                self._draw_block(block)
        elif self.current_state == AnimationState.ENCRYPTING:
            for block in self.data_blocks:
                self._draw_block(block)
            
            if 0.3 <= self.animation_progress < 0.7:
                key_y_offset = 60
                for block in self.data_blocks:
                    self.create_rectangle(
                        int(block.x), int(block.y + key_y_offset),
                        int(block.x + self.block_size), int(block.y + key_y_offset + self.block_size),
                        fill=self.colors['key'], outline='white', width=1
                    )
                
                self.create_text(50, 50, 
                               text="VECTORIZED OPERATION: All blocks encrypted simultaneously!",
                               fill=self.colors['text'], font=('Arial', 14, 'bold'), anchor='nw')
        elif self.current_state == AnimationState.OBFUSCATING:
            if self.animation_progress > 0.3:
                grid_size = int(np.sqrt(len(self.data_blocks)))
                if grid_size > 0:
                    grid_center_x = self.canvas_width // 2
                    grid_center_y = self.canvas_height // 2
                    grid_width = grid_size * (self.block_size + self.block_spacing)
                    start_x = grid_center_x - grid_width // 2
                    start_y = grid_center_y - grid_width // 2
                    
                    for i in range(grid_size + 1):
                        x = start_x + i * (self.block_size + self.block_spacing)
                        self.create_line(x, start_y, x, 
                                       start_y + grid_size * (self.block_size + self.block_spacing),
                                       fill=self.colors['grid'], width=1)
                        y = start_y + i * (self.block_size + self.block_spacing)
                        self.create_line(start_x, y, 
                                       start_x + grid_size * (self.block_size + self.block_spacing), y,
                                       fill=self.colors['grid'], width=1)
            
            for block in self.data_blocks:
                self._draw_block(block)
        elif self.current_state == AnimationState.ANALYZING:
            for block in self.data_blocks:
                self._draw_block(block)
        
        # Draw bins
        if self.current_state in [AnimationState.ANALYZING, AnimationState.COMPLETE]:
            self.create_rectangle(
                self.threat_bin_x - 30, self.threat_bin_y - 30,
                self.threat_bin_x + 30, self.threat_bin_y + 170,
                outline=self.colors['flagged'], width=2, fill='', stipple='gray25'
            )
            self.create_rectangle(
                self.safe_bin_x - 30, self.safe_bin_y - 30,
                self.safe_bin_x + 30, self.safe_bin_y + 170,
                outline=self.colors['allow'], width=2, fill='', stipple='gray25'
            )
            self.create_text(self.threat_bin_x, self.threat_bin_y - 35, text="THREAT",
                           fill=self.colors['text'], font=('Arial', 10, 'bold'))
            self.create_text(self.safe_bin_x, self.safe_bin_y - 35, text="SAFE",
                           fill=self.colors['text'], font=('Arial', 10, 'bold'))
        
        # Draw statistics with better styling
        if self.data_blocks:
            allow_count = sum(1 for b in self.data_blocks if b.status == 'Allow')
            deny_count = sum(1 for b in self.data_blocks if b.status == 'Deny')
            flagged_count = sum(1 for b in self.data_blocks if b.status == 'Flagged')
            encrypted_count = sum(1 for b in self.data_blocks if b.is_encrypted)
            
            # Background box for stats
            self.create_rectangle(5, 5, 450, 55, fill='#1a1a2a', outline=self.colors['accent'], width=2)
            
            stats_text = f"Total: {len(self.data_blocks)} | Allow: {allow_count} | Deny: {deny_count} | Flagged: {flagged_count}"
            if encrypted_count > 0:
                stats_text += f" | Encrypted: {encrypted_count}"
            
            self.create_text(10, 30, text=stats_text, fill=self.colors['text'],
                           font=('Arial', 12, 'bold'), anchor='nw')
        
        # Draw performance benchmark with enhanced styling
        if self.benchmark_results:
            box_x, box_y = 10, self.canvas_height - 90
            box_width, box_height = 420, 80
            
            self.create_rectangle(box_x, box_y, box_x + box_width, box_y + box_height,
                                fill='#1a1a2a', outline=self.colors['accent'], width=2)
            
            loop_time = self.benchmark_results['loop_time']
            numpy_time = self.benchmark_results['numpy_time']
            speedup = self.benchmark_results['speedup']
            
            self.create_text(box_x + 10, box_y + 20,
                           text=f"Loop Time: {loop_time:.3f} ms | NumPy Time: {numpy_time:.3f} ms",
                           fill=self.colors['text'], font=('Arial', 11, 'bold'), anchor='nw')
            self.create_text(box_x + 10, box_y + 45,
                           text=f"Speedup: {speedup:.1f}x faster! (Big O: O(n) vs O(n) with SIMD)",
                           fill=self.colors['accent'], font=('Arial', 11, 'bold'), anchor='nw')
        
        # Draw hover highlight with glow effect
        if self.hovered_block:
            # Outer glow
            for offset in [3, 2, 1]:
                self.create_rectangle(
                    int(self.hovered_block.x - offset), int(self.hovered_block.y - offset),
                    int(self.hovered_block.x + self.block_size + offset),
                    int(self.hovered_block.y + self.block_size + offset),
                    outline='#ffff00', width=1, stipple='gray50'
                )
            # Main highlight
            self.create_rectangle(
                int(self.hovered_block.x - 2), int(self.hovered_block.y - 2),
                int(self.hovered_block.x + self.block_size + 2),
                int(self.hovered_block.y + self.block_size + 2),
                outline='#ffff00', width=3
            )
    
    def _draw_block(self, block):
        """Draw block with enhanced visuals."""
        # Draw shadow
        self.create_rectangle(
            int(block.x + 2), int(block.y + 2),
            int(block.x + self.block_size + 2), int(block.y + self.block_size + 2),
            fill='#000000', outline='', width=0
        )
        # Draw main block
        self.create_rectangle(
            int(block.x), int(block.y),
            int(block.x + self.block_size), int(block.y + self.block_size),
            fill=block.color, outline='white', width=1
        )

class VisualCipherGuardApp:
    """Main application class with enhanced UI."""
    def __init__(self, root):
        self.root = root
        self.root.title("🔒 VisualCipherGuard - Interactive Encryption Visualization")
        # Auto-size window based on content
        self.root.update_idletasks()  # Update to get accurate widget sizes
        # Let window size be determined by content
        self.root.minsize(1200, 700)
        self.root.configure(bg='#0f0f1f')
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('TFrame', background='#0f0f1f')
        
        # Main layout with padding (no title bar)
        main_frame = tk.Frame(root, bg='#0f0f1f')
        main_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        
        # Horizontal layout: Left (main) + Right (memory view)
        content_frame = tk.Frame(main_frame, bg='#0f0f1f')
        content_frame.pack(fill=tk.BOTH, expand=True)
        
        # Left side: Main content
        left_frame = tk.Frame(content_frame, bg='#0f0f1f')
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # Enhanced control panel (compact, no label frame)
        control_frame = tk.Frame(left_frame, bg='#1a1a2a', relief=tk.FLAT)
        control_frame.pack(fill=tk.X, pady=(0, 8))
        
        # Button container
        btn_container = tk.Frame(control_frame, bg='#1a1a2a')
        btn_container.pack()
        
        btn1 = ModernButton(btn_container, text="1️⃣ Generate Data", 
                           command=self._on_generate,
                           bg='#2a4a2a', hover_bg='#3a5a3a', active_bg='#4a6a4a',
                           fg='white', font=('Arial', 10, 'bold'),
                           padx=15, pady=8)
        btn1.pack(side=tk.LEFT, padx=5)
        
        btn2 = ModernButton(btn_container, text="2️⃣ Encrypt", 
                           command=self._on_encrypt,
                           bg='#2a2a4a', hover_bg='#3a3a5a', active_bg='#4a4a6a',
                           fg='white', font=('Arial', 10, 'bold'),
                           padx=15, pady=8)
        btn2.pack(side=tk.LEFT, padx=5)
        
        btn3 = ModernButton(btn_container, text="3️⃣ Obfuscate", 
                           command=self._on_obfuscate,
                           bg='#4a2a4a', hover_bg='#5a3a5a', active_bg='#6a4a6a',
                           fg='white', font=('Arial', 10, 'bold'),
                           padx=15, pady=8)
        btn3.pack(side=tk.LEFT, padx=5)
        
        btn4 = ModernButton(btn_container, text="4️⃣ Analyze", 
                           command=self._on_analyze,
                           bg='#4a2a2a', hover_bg='#5a3a3a', active_bg='#6a4a4a',
                           fg='white', font=('Arial', 10, 'bold'),
                           padx=15, pady=8)
        btn4.pack(side=tk.LEFT, padx=5)
        
        btn_reset = ModernButton(btn_container, text="🔄 Reset", 
                                command=self._on_reset,
                                bg='#4a0000', hover_bg='#5a0000', active_bg='#6a0000',
                                fg='white', font=('Arial', 10, 'bold'),
                                padx=15, pady=8)
        btn_reset.pack(side=tk.LEFT, padx=5)
        
        btn_export = ModernButton(btn_container, text="💾 Export", 
                                 command=self._on_export,
                                 bg='#4a4a00', hover_bg='#5a5a00', active_bg='#6a6a00',
                                 fg='white', font=('Arial', 10, 'bold'),
                                 padx=15, pady=8, tooltip='Export data to CSV/Excel (Ctrl+E)')
        btn_export.pack(side=tk.LEFT, padx=5)
        
        # New buttons row
        btn_row2 = tk.Frame(control_frame, bg='#1a1a2a')
        btn_row2.pack(pady=(5, 0))
        
        btn_auto = ModernButton(btn_row2, text="▶️ Auto Run", 
                               command=self._on_auto_run,
                               bg='#004a4a', hover_bg='#005a5a', active_bg='#006a6a',
                               fg='white', font=('Arial', 10, 'bold'),
                               padx=15, pady=8, tooltip='Run all steps automatically (F5)')
        btn_auto.pack(side=tk.LEFT, padx=5)
        
        btn_settings = ModernButton(btn_row2, text="⚙️ Settings", 
                                   command=self._on_settings,
                                   bg='#2a2a2a', hover_bg='#3a3a3a', active_bg='#4a4a4a',
                                   fg='white', font=('Arial', 10, 'bold'),
                                   padx=15, pady=8, tooltip='Open settings panel (F2)')
        btn_settings.pack(side=tk.LEFT, padx=5)
        
        btn_save = ModernButton(btn_row2, text="💾 Save", 
                               command=self._on_save,
                               bg='#2a4a2a', hover_bg='#3a5a3a', active_bg='#4a6a4a',
                               fg='white', font=('Arial', 10, 'bold'),
                               padx=15, pady=8, tooltip='Save current state (Ctrl+S)')
        btn_save.pack(side=tk.LEFT, padx=5)
        
        btn_load = ModernButton(btn_row2, text="📂 Load", 
                               command=self._on_load,
                               bg='#2a2a4a', hover_bg='#3a3a5a', active_bg='#4a4a6a',
                               fg='white', font=('Arial', 10, 'bold'),
                               padx=15, pady=8, tooltip='Load saved state (Ctrl+O)')
        btn_load.pack(side=tk.LEFT, padx=5)
        
        btn_export_img = ModernButton(btn_row2, text="🖼️ Export Image", 
                                     command=self._on_export_image,
                                     bg='#4a2a4a', hover_bg='#5a3a5a', active_bg='#6a4a6a',
                                     fg='white', font=('Arial', 10, 'bold'),
                                     padx=15, pady=8, tooltip='Export canvas as image (Ctrl+I)')
        btn_export_img.pack(side=tk.LEFT, padx=5)
        
        btn_visualize = ModernButton(btn_row2, text="📊 Visualize", 
                                    command=self._on_visualize_threats,
                                    bg='#4a2a2a', hover_bg='#5a3a3a', active_bg='#6a4a4a',
                                    fg='white', font=('Arial', 10, 'bold'),
                                    padx=15, pady=8, tooltip='Show threat visualization chart (F6)')
        btn_visualize.pack(side=tk.LEFT, padx=5)
        
        btn_about = ModernButton(btn_row2, text="ℹ️ About", 
                                command=self._on_about,
                                bg='#2a2a2a', hover_bg='#3a3a3a', active_bg='#4a4a4a',
                                fg='white', font=('Arial', 10, 'bold'),
                                padx=15, pady=8, tooltip='About this application (F1)')
        btn_about.pack(side=tk.LEFT, padx=5)
        
        # Canvas with border
        canvas_frame = tk.Frame(left_frame, bg='#1a1a2a', relief=tk.FLAT)
        canvas_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
        
        self.canvas = SimulationCanvas(canvas_frame, width=900, height=550)
        self.canvas.app = self
        self.canvas.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        # Enhanced log box
        log_frame = tk.LabelFrame(left_frame, text="Operations Log", 
                                  bg='#1a1a2a', fg='#00aaff',
                                  font=('Arial', 10, 'bold'),
                                  relief=tk.FLAT, padx=10, pady=10)
        log_frame.pack(fill=tk.BOTH, expand=False)
        
        self.log_box = scrolledtext.ScrolledText(log_frame, height=8, 
                                                 bg='#0a0a1a', fg='#00ff88',
                                                 font=('Consolas', 9), 
                                                 wrap=tk.WORD,
                                                 insertbackground='#00ff88',
                                                 selectbackground='#2a4a2a',
                                                 relief=tk.FLAT, borderwidth=0)
        self.log_box.pack(fill=tk.BOTH, expand=True)
        self.log_box.insert('1.0', "✅ Ready. Click 'Generate Data' to start the simulation.")
        self.log_box.config(state=tk.DISABLED)
        
        # Progress Bar
        progress_frame = tk.Frame(left_frame, bg='#1a1a2a')
        progress_frame.pack(fill=tk.X, pady=(10, 5))
        
        tk.Label(progress_frame, text="Progress:", bg='#1a1a2a', fg='#ffffff',
                font=('Arial', 9)).pack(side=tk.LEFT, padx=(10, 5))
        
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var,
                                           maximum=100, length=400, mode='determinate')
        self.progress_bar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        self.progress_label = tk.Label(progress_frame,
                                       text="0%",
                                       bg='#1a1a2a', fg='#00ff88',
                                       font=('Arial', 9, 'bold'),
                                       width=5)
        self.progress_label.pack(side=tk.RIGHT, padx=10)
        
        # Status bar at bottom
        status_frame = tk.Frame(left_frame, bg='#1a1a2a', height=30)
        status_frame.pack(fill=tk.X, pady=(5, 0))
        status_frame.pack_propagate(False)
        
        self.status_label = tk.Label(status_frame, 
                                     text="Ready | Status: IDLE",
                                     bg='#1a1a2a', fg='#00aaff',
                                     font=('Arial', 9),
                                     anchor='w', padx=10)
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # Search and Filter
        search_frame = tk.Frame(status_frame, bg='#1a1a2a')
        search_frame.pack(side=tk.RIGHT, padx=10)
        
        tk.Label(search_frame, text="🔍", bg='#1a1a2a', fg='#ffffff',
                font=('Arial', 9)).pack(side=tk.LEFT, padx=(0, 5))
        
        self.search_var = tk.StringVar()
        self.search_var.trace('w', self._on_search_change)
        search_entry = tk.Entry(search_frame, textvariable=self.search_var,
                               bg='#0a0a1a', fg='#ffffff', width=15,
                               font=('Arial', 8), relief=tk.FLAT, insertbackground='#ffffff')
        search_entry.pack(side=tk.LEFT)
        
        # Settings
        self.settings = {
            'num_blocks': 100,
            'animation_speed': 0.02,
            'colors': {
                'allow': '#00ff88',
                'deny': '#ffaa00',
                'flagged': '#ff4444',
                'encrypted': '#aa44ff'
            }
        }
        
        # Keyboard shortcuts
        self.root.bind('<F1>', lambda e: self._on_about())
        self.root.bind('<F2>', lambda e: self._on_settings())
        self.root.bind('<F5>', lambda e: self._on_auto_run())
        self.root.bind('<F6>', lambda e: self._on_visualize_threats())
        self.root.bind('<Control-s>', lambda e: self._on_save())
        self.root.bind('<Control-o>', lambda e: self._on_load())
        self.root.bind('<Control-e>', lambda e: self._on_export())
        self.root.bind('<Control-i>', lambda e: self._on_export_image())
        
        # Right side: Panels container
        right_panel = tk.Frame(content_frame, bg='#0f0f1f', width=300)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, padx=(15, 0))
        right_panel.pack_propagate(False)
        
        # Enhanced Memory View Panel
        memory_frame = tk.Frame(right_panel, bg='#1a1a2a', relief=tk.FLAT)
        memory_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        
        # Memory Inspector title
        memory_title = tk.Label(memory_frame, text="🔍 Memory Inspector (Hex/Binary)",
                               bg='#1a1a2a', fg='#00aaff', 
                               font=('Arial', 11, 'bold'),
                               anchor='w')
        memory_title.pack(fill=tk.X, padx=15, pady=(15, 10))
        
        tk.Label(memory_frame, 
                text="Hover over any block to inspect its values",
                bg='#1a1a2a', fg='#888', font=('Arial', 9, 'italic'),
                wraplength=300).pack(anchor='w', pady=(0, 15))
        
        # Value displays with better styling
        value_frame = tk.Frame(memory_frame, bg='#1a1a2a')
        value_frame.pack(fill=tk.BOTH, expand=True)
        
        self.decimal_label = tk.Label(value_frame, text="Decimal: --",
                                     bg='#0a0a1a', fg='#00ff88', 
                                     font=('Consolas', 12, 'bold'),
                                     anchor='w', padx=10, pady=8,
                                     relief=tk.FLAT)
        self.decimal_label.pack(fill=tk.X, pady=5)
        
        self.hex_label = tk.Label(value_frame, text="Hexadecimal: --",
                                  bg='#0a0a1a', fg='#00aaff', 
                                  font=('Consolas', 12, 'bold'),
                                  anchor='w', padx=10, pady=8,
                                  relief=tk.FLAT)
        self.hex_label.pack(fill=tk.X, pady=5)
        
        self.binary_label = tk.Label(value_frame, text="Binary: --",
                                    bg='#0a0a1a', fg='#ffaa00', 
                                    font=('Consolas', 10, 'bold'),
                                    wraplength=300, justify='left',
                                    anchor='w', padx=10, pady=8,
                                    relief=tk.FLAT)
        self.binary_label.pack(fill=tk.X, pady=5)
        
        self.status_label = tk.Label(value_frame, text="Status: --",
                                    bg='#0a0a1a', fg='#ffffff', 
                                    font=('Consolas', 11, 'bold'),
                                    anchor='w', padx=10, pady=8,
                                    relief=tk.FLAT)
        self.status_label.pack(fill=tk.X, pady=5)
        
        self.encrypted_label = tk.Label(value_frame, text="Encrypted: --",
                                       bg='#0a0a1a', fg='#aa44ff', 
                                       font=('Consolas', 11, 'bold'),
                                       anchor='w', padx=10, pady=8,
                                       relief=tk.FLAT)
        self.encrypted_label.pack(fill=tk.X, pady=5)
        
        # Additional info labels
        self.ip_label = tk.Label(value_frame, text="Source IP: --",
                                bg='#0a0a1a', fg='#00ffff', 
                                font=('Consolas', 10, 'bold'),
                                anchor='w', padx=10, pady=8,
                                relief=tk.FLAT)
        self.ip_label.pack(fill=tk.X, pady=5)
        
        self.username_label = tk.Label(value_frame, text="Username: --",
                                      bg='#0a0a1a', fg='#ffff00', 
                                      font=('Consolas', 10, 'bold'),
                                      anchor='w', padx=10, pady=8,
                                      relief=tk.FLAT)
        self.username_label.pack(fill=tk.X, pady=5)
        
        # Separator
        separator = tk.Frame(value_frame, bg='#2a2a4a', height=2)
        separator.pack(fill=tk.X, pady=10)
        
        # Statistics panel
        stats_label = tk.Label(value_frame, text="📊 Statistics",
                              bg='#1a1a2a', fg='#00aaff',
                              font=('Arial', 10, 'bold'))
        stats_label.pack(anchor='w', pady=(5, 10))
        
        self.stats_frame = tk.Frame(value_frame, bg='#1a1a2a')
        self.stats_frame.pack(fill=tk.X)
        
        self.total_blocks_label = tk.Label(self.stats_frame, text="Total Blocks: 0",
                                           bg='#0a0a1a', fg='#ffffff',
                                           font=('Consolas', 10),
                                           anchor='w', padx=10, pady=5,
                                           relief=tk.FLAT)
        self.total_blocks_label.pack(fill=tk.X)
        
        self.encrypted_count_label = tk.Label(self.stats_frame, text="Encrypted: 0",
                                              bg='#0a0a1a', fg='#aa44ff',
                                              font=('Consolas', 10),
                                              anchor='w', padx=10, pady=5,
                                              relief=tk.FLAT)
        self.encrypted_count_label.pack(fill=tk.X)
    
    def _create_performance_panel(self, parent):
        """Create Performance Benchmark panel."""
        perf_frame = tk.LabelFrame(parent,
                                  text="⚡ Performance Benchmark (Loop vs NumPy)",
                                  bg='#1a1a2a', fg='#00ff88',
                                  font=('Arial', 11, 'bold'),
                                  padx=15, pady=15, relief=tk.FLAT)
        perf_frame.pack(fill=tk.BOTH, expand=False)
        
        # Instructions
        tk.Label(perf_frame,
                text="Click 'Encrypt' to see performance comparison",
                bg='#1a1a2a', fg='#888', font=('Arial', 9, 'italic'),
                wraplength=260).pack(anchor='w', pady=(0, 10))
        
        # Speedometer Canvas
        speedo_frame = tk.Frame(perf_frame, bg='#1a1a2a')
        speedo_frame.pack(fill=tk.X, padx=15, pady=(0, 10))
        
        self.speedometer_canvas = tk.Canvas(speedo_frame, width=270, height=160,
                                           bg='#0a0a1a', highlightthickness=0)
        self.speedometer_canvas.pack()
        
        # Results frame
        results_frame = tk.Frame(perf_frame, bg='#1a1a2a')
        results_frame.pack(fill=tk.BOTH, expand=True, padx=15)
        
        # Loop Time
        loop_frame = tk.Frame(results_frame, bg='#0a0a1a', relief=tk.FLAT)
        loop_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(loop_frame, text="Python Loop:",
                bg='#0a0a1a', fg='#ffaa00',
                font=('Arial', 10, 'bold'),
                anchor='w', padx=10, pady=5).pack(side=tk.LEFT)
        
        self.loop_time_label = tk.Label(loop_frame, text="-- ms",
                                        bg='#0a0a1a', fg='#ffaa00',
                                        font=('Consolas', 11, 'bold'),
                                        anchor='e', padx=10, pady=5)
        self.loop_time_label.pack(side=tk.RIGHT)
        
        # NumPy Time
        numpy_frame = tk.Frame(results_frame, bg='#0a0a1a', relief=tk.FLAT)
        numpy_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(numpy_frame, text="NumPy Vectorized:",
                bg='#0a0a1a', fg='#00ff88',
                font=('Arial', 10, 'bold'),
                anchor='w', padx=10, pady=5).pack(side=tk.LEFT)
        
        self.numpy_time_label = tk.Label(numpy_frame, text="-- ms",
                                         bg='#0a0a1a', fg='#00ff88',
                                         font=('Consolas', 11, 'bold'),
                                         anchor='e', padx=10, pady=5)
        self.numpy_time_label.pack(side=tk.RIGHT)
        
        # Separator
        separator = tk.Frame(results_frame, bg='#2a2a4a', height=2)
        separator.pack(fill=tk.X, pady=10)
        
        # Speedup
        speedup_frame = tk.Frame(results_frame, bg='#1a2a1a', relief=tk.FLAT)
        speedup_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(speedup_frame, text="Speedup:",
                bg='#1a2a1a', fg='#ffffff',
                font=('Arial', 11, 'bold'),
                anchor='w', padx=10, pady=8).pack(side=tk.LEFT)
        
        self.speedup_label = tk.Label(speedup_frame, text="--x",
                                     bg='#1a2a1a', fg='#00ff88',
                                     font=('Consolas', 14, 'bold'),
                                     anchor='e', padx=10, pady=8)
        self.speedup_label.pack(side=tk.RIGHT)
        
        # Details
        details_frame = tk.Frame(results_frame, bg='#0a0a1a', relief=tk.FLAT)
        details_frame.pack(fill=tk.X, pady=(10, 0))
        
        self.details_label = tk.Label(details_frame,
                                      text="No benchmark data yet.\nRun encryption to see results.",
                                      bg='#0a0a1a', fg='#888',
                                      font=('Arial', 8),
                                      justify='left',
                                      wraplength=240,
                                      anchor='w', padx=10, pady=6)
        self.details_label.pack(fill=tk.X)
        
        # Initialize speedometer with empty state
        try:
            self._draw_speedometer(0)
        except Exception as e:
            print(f"Error initializing speedometer: {e}")
    
    def _draw_speedometer(self, speedup=0):
        """Draw speedometer gauge showing Loop vs NumPy performance."""
        if not hasattr(self, 'speedometer_canvas'):
            return
        
        try:
            canvas = self.speedometer_canvas
            canvas.delete("all")
            
            width = 270
            height = 160
            center_x = width // 2
            center_y = height - 15
            radius = 65
            
            # Draw background arc (full semicircle)
            canvas.create_arc(center_x - radius, center_y - radius,
                             center_x + radius, center_y + radius,
                             start=0, extent=180, outline='#2a2a4a', width=15,
                             style='arc', fill='')
            
            # Calculate speedup percentage (cap at 1000x for display)
            max_speedup = 1000
            display_speedup = min(speedup, max_speedup)
            speedup_percent = (display_speedup / max_speedup) * 100
            
            # Color zones
            if speedup == 0:
                # No data - gray
                color = '#2a2a4a'
                extent = 0
            elif speedup < 10:
                # Slow - red/orange
                color = '#ff4444'
                extent = (speedup / max_speedup) * 180
            elif speedup < 100:
                # Medium - yellow
                color = '#ffaa00'
                extent = (speedup / max_speedup) * 180
            elif speedup < 500:
                # Fast - green
                color = '#00ff88'
                extent = (speedup / max_speedup) * 180
            else:
                # Very fast - bright green
                color = '#00ff00'
                extent = min(180, (speedup / max_speedup) * 180)
            
            # Draw speedup arc
            if extent > 0:
                canvas.create_arc(center_x - radius, center_y - radius,
                                 center_x + radius, center_y + radius,
                                 start=0, extent=extent, outline=color, width=15,
                                 style='arc', fill='')
            
            # Draw needle (if speedup > 0)
            if speedup > 0:
                angle = (extent - 90) * 3.14159 / 180  # Convert to radians, offset by 90
                needle_length = radius - 10
                needle_x = center_x + needle_length * np.cos(angle)
                needle_y = center_y + needle_length * np.sin(angle)
                
                canvas.create_line(center_x, center_y, needle_x, needle_y,
                                 fill=color, width=3, arrow='last', arrowshape=(10, 12, 3))
            
            # Draw center circle
            canvas.create_oval(center_x - 8, center_y - 8,
                              center_x + 8, center_y + 8,
                              fill='#1a1a2a', outline=color if speedup > 0 else '#2a2a4a', width=2)
            
            # Draw labels
            canvas.create_text(center_x, 20, text="Speedup Ratio",
                              fill='#ffffff', font=('Arial', 12, 'bold'))
            
            if speedup > 0:
                speedup_text = f"{speedup:.1f}x"
                if speedup >= max_speedup:
                    speedup_text = f">{max_speedup}x"
                canvas.create_text(center_x, center_y - 30, text=speedup_text,
                                 fill=color, font=('Arial', 18, 'bold'))
            else:
                canvas.create_text(center_x, center_y - 30, text="--x",
                                 fill='#888', font=('Arial', 18, 'bold'))
            
            # Draw scale markers
            for i in range(0, 181, 30):  # Every 30 degrees
                angle_rad = (i - 90) * 3.14159 / 180
                start_x = center_x + (radius - 5) * np.cos(angle_rad)
                start_y = center_y + (radius - 5) * np.sin(angle_rad)
                end_x = center_x + (radius + 5) * np.cos(angle_rad)
                end_y = center_y + (radius + 5) * np.sin(angle_rad)
                
                canvas.create_line(start_x, start_y, end_x, end_y,
                                 fill='#2a2a4a', width=2)
                
                # Scale labels
                if i == 0:
                    label = "0x"
                elif i == 90:
                    label = "500x"
                elif i == 180:
                    label = "1000x"
                else:
                    label = f"{int((i/180) * max_speedup)}x"
                
                label_x = center_x + (radius + 20) * np.cos(angle_rad)
                label_y = center_y + (radius + 20) * np.sin(angle_rad)
                canvas.create_text(label_x, label_y, text=label,
                                  fill='#888', font=('Arial', 8))
            
            # Draw comparison bars at bottom
            bar_y = height - 15
            bar_height = 8
            bar_width = 110
            
            # Loop bar (left, orange)
            canvas.create_rectangle(20, bar_y, 20 + bar_width, bar_y + bar_height,
                                  fill='#ffaa00', outline='#ffaa00')
            canvas.create_text(20 + bar_width // 2, bar_y + bar_height // 2,
                              text="Loop", fill='#000000', font=('Arial', 8, 'bold'))
            
            # NumPy bar (right, green) - scaled by speedup
            if speedup > 0:
                numpy_bar_width = min(bar_width, bar_width * (speedup / 100))
                numpy_x = width - 20 - numpy_bar_width
                canvas.create_rectangle(numpy_x, bar_y, width - 20, bar_y + bar_height,
                                      fill='#00ff88', outline='#00ff88')
                canvas.create_text(numpy_x + numpy_bar_width // 2, bar_y + bar_height // 2,
                                  text="NumPy", fill='#000000', font=('Arial', 8, 'bold'))
        except Exception as e:
            print(f"Error in _draw_speedometer: {e}")
            import traceback
            traceback.print_exc()
    
    def update_performance_view(self):
        """Update Performance Benchmark panel with results."""
        if not hasattr(self.canvas, 'benchmark_results') or not self.canvas.benchmark_results:
            self.loop_time_label.config(text="-- ms")
            self.numpy_time_label.config(text="-- ms")
            self.speedup_label.config(text="--x")
            self.details_label.config(
                text="No benchmark data yet.\nRun encryption to see results.",
                fg='#888'
            )
            # Draw empty speedometer
            try:
                if hasattr(self, 'speedometer_canvas'):
                    self._draw_speedometer(0)
            except Exception as e:
                print(f"Error drawing empty speedometer: {e}")
            return
        
        results = self.canvas.benchmark_results
        loop_time = results['loop_time']
        numpy_time = results['numpy_time']
        speedup = results['speedup']
        
        # Update labels
        self.loop_time_label.config(text=f"{loop_time:.3f} ms")
        self.numpy_time_label.config(text=f"{numpy_time:.3f} ms")
        self.speedup_label.config(text=f"{speedup:.1f}x")
        
        # Draw speedometer
        try:
            if hasattr(self, 'speedometer_canvas'):
                self._draw_speedometer(speedup)
            else:
                print("Warning: speedometer_canvas not found")
        except Exception as e:
            print(f"Error drawing speedometer: {e}")
        
        # Update details
        if speedup > 100:
            details_text = f"NumPy is {speedup:.1f}x faster!\n\n"
            details_text += "✓ SIMD instructions\n"
            details_text += "✓ C implementation\n"
            details_text += "✓ Vectorized operations"
            color = '#00ff88'
        elif speedup > 10:
            details_text = f"NumPy is {speedup:.1f}x faster!\n\n"
            details_text += "Good performance gain\n"
            details_text += "from vectorization."
            color = '#00aaff'
        else:
            details_text = f"NumPy is {speedup:.1f}x faster.\n\n"
            details_text += "Small dataset - overhead\n"
            details_text += "reduces advantage."
            color = '#ffaa00'
        
        self.details_label.config(text=details_text, fg=color)
    
    def update_memory_view(self, block: Optional[DataBlock]):
        """Update Memory View panel with block information."""
        if block is None:
            self.decimal_label.config(text="Decimal: --")
            self.hex_label.config(text="Hexadecimal: --")
            self.binary_label.config(text="Binary: --")
            self.status_label.config(text="Status: --")
            self.encrypted_label.config(text="Encrypted: --")
            self.ip_label.config(text="Source IP: --")
            self.username_label.config(text="Username: --")
            self._update_statistics()
            return
        
        display_value = block.encrypted_value if block.is_encrypted and block.encrypted_value > 0 else block.value
        
        self.decimal_label.config(text=f"Decimal: {display_value:,}")
        self.hex_label.config(text=f"Hexadecimal: {hex(display_value)}")
        
        binary_str = bin(display_value)
        if len(binary_str) > 10:
            binary_formatted = binary_str[:2]
            bits = binary_str[2:]
            for i in range(0, len(bits), 8):
                binary_formatted += " " + bits[i:i+8]
            self.binary_label.config(text=f"Binary: {binary_formatted}")
        else:
            self.binary_label.config(text=f"Binary: {binary_str}")
        
        self.status_label.config(text=f"Status: {block.status}")
        
        if block.is_encrypted and block.encrypted_value != block.value:
            self.encrypted_label.config(
                text=f"Encrypted: {block.encrypted_value:,} (0x{hex(block.encrypted_value)[2:].upper()})"
            )
        else:
            self.encrypted_label.config(text="Encrypted: --")
        
        self.ip_label.config(text=f"Source IP: {block.source_ip}")
        self.username_label.config(text=f"Username: {block.username}")
        
        self._update_statistics()
    
    def _update_statistics(self):
        """Update statistics panel."""
        if not self.canvas.data_blocks:
            self.total_blocks_label.config(text="Total Blocks: 0")
            self.encrypted_count_label.config(text="Encrypted: 0")
            return
        
        total = len(self.canvas.data_blocks)
        encrypted = sum(1 for b in self.canvas.data_blocks if b.is_encrypted)
        allow_count = sum(1 for b in self.canvas.data_blocks if b.status == 'Allow')
        deny_count = sum(1 for b in self.canvas.data_blocks if b.status == 'Deny')
        flagged_count = sum(1 for b in self.canvas.data_blocks if b.status == 'Flagged')
        
        self.total_blocks_label.config(text=f"Total Blocks: {total}")
        self.encrypted_count_label.config(text=f"Encrypted: {encrypted} | Allow: {allow_count} | Deny: {deny_count} | Flagged: {flagged_count}")
    
    def _on_generate(self):
        """Handle Generate Data button."""
        self.log_box.config(state=tk.NORMAL)
        self.log_box.delete('1.0', tk.END)
        self.log_box.insert('1.0', "🔄 Generating network traffic data...\n"
                                  "📦 Creating 100 random network packets with:\n"
                                  "   • Random IP addresses\n"
                                  "   • Random payload sizes (0-10000 bytes)\n"
                                  "   • Security status (Allow/Deny/Flagged)\n\n"
                                  "✨ Animation: Blocks appearing from left to right.")
        self.log_box.config(state=tk.DISABLED)
        num_blocks = self.settings.get('num_blocks', 100)
        self.canvas.start_generation(num_blocks)
        self._update_status("Generating data...", "Progress: 0%")
    
    def _on_encrypt(self):
        """Handle Encrypt button."""
        self.log_box.config(state=tk.NORMAL)
        self.log_box.delete('1.0', tk.END)
        self.log_box.insert('1.0', "🔐 Executing Vectorized XOR Encryption...\n\n"
                                  "📊 Mathematical Operation:\n"
                                  "   encrypted_data = original_data ^ key\n\n"
                                  "⚡ Key Concept: VECTORIZATION\n"
                                  "   • NumPy performs XOR on entire array simultaneously\n"
                                  "   • All 100 blocks encrypted in one operation\n"
                                  "   • No loops needed - ~100-1000x faster!\n\n"
                                  "✨ Animation: Key blocks merge with data blocks simultaneously.")
        self.log_box.config(state=tk.DISABLED)
        self.canvas.start_encryption()
        self._update_status("Encrypting data...", "Progress: 0%")
        self.progress_var.set(0)
        self.progress_label.config(text="0%")
        # Update performance view after encryption completes (benchmark runs during encryption)
        self.root.after(500, self.update_performance_view)
    
    def _on_obfuscate(self):
        """Handle Obfuscate button."""
        self.log_box.config(state=tk.NORMAL)
        self.log_box.delete('1.0', tk.END)
        self.log_box.insert('1.0', "🔄 Performing Matrix Obfuscation...\n\n"
                                  "📐 Phase 1: RESHAPE\n"
                                  "   • Converting 1D array (100 elements) to 2D matrix (10x10)\n"
                                  "   • Blocks rearrange from line to grid structure\n\n"
                                  "🔄 Phase 2: TRANSPOSE\n"
                                  "   • Matrix rows become columns\n"
                                  "   • Visual rotation: grid rotates 90 degrees\n"
                                  "   • Mathematical: matrix[i,j] → matrix[j,i]\n\n"
                                  "✨ Animation: Blocks form grid, then transpose.")
        self.log_box.config(state=tk.DISABLED)
        self.canvas.start_obfuscation()
        self._update_status("Obfuscating matrix...", "Progress: 0%")
        self.progress_var.set(0)
        self.progress_label.config(text="0%")
    
    def _on_analyze(self):
        """Handle Analyze button."""
        self.log_box.config(state=tk.NORMAL)
        self.log_box.delete('1.0', tk.END)
        self.log_box.insert('1.0', "🔍 Analyzing Network Threats...\n\n"
                                  "📋 Process:\n"
                                  "   1. Filter blocks with 'Flagged' status\n"
                                  "   2. Group by source IP address\n"
                                  "   3. Count suspicious activities\n"
                                  "   4. Sort by threat count\n\n"
                                  "✨ Animation: Red blocks → Threat Bin, Green blocks → Safe Bin")
        self.log_box.config(state=tk.DISABLED)
        self.canvas.start_analysis()
        self._update_status("Analyzing threats...", "Progress: 0%")
        self.progress_var.set(0)
        self.progress_label.config(text="0%")
    
    def _on_reset(self):
        """Handle Reset button."""
        self.canvas.animation_running = False
        self.canvas.current_state = AnimationState.IDLE
        self.canvas.data_blocks.clear()
        self.canvas.animation_progress = 0.0
        self.canvas.blocks_to_show = 0
        self.canvas.benchmark_results = None
        self.canvas.delete("all")
        self.log_box.config(state=tk.NORMAL)
        self.log_box.delete('1.0', tk.END)
        self.log_box.insert('1.0', "✅ Reset complete. Ready for new simulation.")
        self.log_box.config(state=tk.DISABLED)
        self.update_memory_view(None)
        self.update_performance_view()  # Reset performance view
        self._update_status("Ready", "Progress: 0%")
        self.progress_var.set(0)
        self.progress_label.config(text="0%")
    
    def _update_status(self, status_text, progress_text=""):
        """Update status bar."""
        self.status_label.config(text=f"Status: {status_text}")
        if progress_text:
            self.progress_label.config(text=progress_text.split(": ")[-1] if ":" in progress_text else progress_text)
    
    def _on_auto_run(self):
        """Run all steps automatically."""
        if not self.canvas.data_blocks:
            self._on_generate()
            self.root.after(2000, self._on_auto_run_step2)
        else:
            self._on_auto_run_step2()
    
    def _on_auto_run_step2(self):
        """Continue auto run."""
        if self.canvas.current_state == AnimationState.COMPLETE and not self.canvas.data_blocks[0].is_encrypted:
            self._on_encrypt()
            self.root.after(2000, self._on_auto_run_step3)
        elif self.canvas.current_state == AnimationState.COMPLETE:
            self._on_auto_run_step3()
    
    def _on_auto_run_step3(self):
        """Continue auto run."""
        if self.canvas.current_state == AnimationState.COMPLETE:
            self._on_obfuscate()
            self.root.after(2000, self._on_auto_run_step4)
    
    def _on_auto_run_step4(self):
        """Continue auto run."""
        if self.canvas.current_state == AnimationState.COMPLETE:
            self._on_analyze()
    
    def _on_settings(self):
        """Open settings dialog."""
        settings_window = tk.Toplevel(self.root)
        settings_window.title("⚙️ Settings")
        settings_window.geometry("400x300")
        settings_window.configure(bg='#1a1a2a')
        settings_window.transient(self.root)
        settings_window.grab_set()
        
        tk.Label(settings_window, text="Settings", bg='#1a1a2a', fg='#00aaff',
                font=('Arial', 14, 'bold')).pack(pady=10)
        
        # Number of blocks
        blocks_frame = tk.Frame(settings_window, bg='#1a1a2a')
        blocks_frame.pack(fill=tk.X, padx=20, pady=10)
        tk.Label(blocks_frame, text="Number of Blocks:", bg='#1a1a2a', fg='#ffffff',
                font=('Arial', 10)).pack(side=tk.LEFT)
        blocks_var = tk.IntVar(value=self.settings['num_blocks'])
        blocks_spin = tk.Spinbox(blocks_frame, from_=10, to=500, textvariable=blocks_var,
                                bg='#0a0a1a', fg='#ffffff', width=10)
        blocks_spin.pack(side=tk.RIGHT)
        
        # Animation speed
        speed_frame = tk.Frame(settings_window, bg='#1a1a2a')
        speed_frame.pack(fill=tk.X, padx=20, pady=10)
        tk.Label(speed_frame, text="Animation Speed:", bg='#1a1a2a', fg='#ffffff',
                font=('Arial', 10)).pack(side=tk.LEFT)
        speed_var = tk.DoubleVar(value=self.settings['animation_speed'])
        speed_scale = tk.Scale(speed_frame, from_=0.01, to=0.1, resolution=0.01,
                              orient=tk.HORIZONTAL, variable=speed_var,
                              bg='#0a0a1a', fg='#ffffff', length=200)
        speed_scale.pack(side=tk.RIGHT)
        
        def save_settings():
            self.settings['num_blocks'] = blocks_var.get()
            self.settings['animation_speed'] = speed_var.get()
            self.canvas.animation_speed = speed_var.get()
            settings_window.destroy()
            messagebox.showinfo("Settings Saved", "Settings have been saved successfully!")
        
        btn_save = ModernButton(settings_window, text="Save", command=save_settings,
                               bg='#2a4a2a', hover_bg='#3a5a3a', active_bg='#4a6a4a',
                               fg='white', font=('Arial', 10, 'bold'),
                               padx=20, pady=10)
        btn_save.pack(pady=20)
    
    def _on_save(self):
        """Save current state to file."""
        if not self.canvas.data_blocks:
            messagebox.showwarning("No Data", "No data to save. Please generate data first.")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".vcg",
            filetypes=[("VisualCipherGuard", "*.vcg"), ("All Files", "*.*")]
        )
        
        if filename:
            try:
                save_data = {
                    'data_blocks': [asdict(block) for block in self.canvas.data_blocks],
                    'settings': self.settings,
                    'current_state': self.canvas.current_state.value
                }
                with open(filename, 'wb') as f:
                    pickle.dump(save_data, f)
                messagebox.showinfo("Save Successful", f"State saved to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Save Error", f"Error saving file:\n{str(e)}")
    
    def _on_load(self):
        """Load state from file."""
        filename = filedialog.askopenfilename(
            filetypes=[("VisualCipherGuard", "*.vcg"), ("All Files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'rb') as f:
                    save_data = pickle.load(f)
                
                # Restore data blocks
                self.canvas.data_blocks = [DataBlock(**block) for block in save_data['data_blocks']]
                self.settings = save_data.get('settings', self.settings)
                self.canvas.current_state = AnimationState(save_data.get('current_state', 'idle'))
                
                self.canvas.delete("all")
                self.canvas._draw()
                self._update_statistics()
                messagebox.showinfo("Load Successful", f"State loaded from:\n{filename}")
            except Exception as e:
                messagebox.showerror("Load Error", f"Error loading file:\n{str(e)}")
    
    def _on_export_image(self):
        """Export canvas as image."""
        if not self.canvas.data_blocks:
            messagebox.showwarning("No Data", "No data to export. Please generate data first.")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".png",
            filetypes=[("PNG Image", "*.png"), ("All Files", "*.*")]
        )
        
        if filename:
            try:
                if PIL_AVAILABLE:
                    # Use PIL to capture canvas
                    self.canvas.update()
                    x = self.root.winfo_rootx() + self.canvas.winfo_x()
                    y = self.root.winfo_rooty() + self.canvas.winfo_y()
                    x1 = x + self.canvas.winfo_width()
                    y1 = y + self.canvas.winfo_height()
                    
                    from PIL import ImageGrab
                    img = ImageGrab.grab(bbox=(x, y, x1, y1))
                    img.save(filename)
                    messagebox.showinfo("Export Successful", f"Image saved to:\n{filename}")
                else:
                    # Fallback: export as PostScript
                    self.canvas.postscript(file=filename.replace('.png', '.ps'))
                    messagebox.showinfo("Export Successful", 
                                      f"Image exported as PostScript:\n{filename.replace('.png', '.ps')}\n\n"
                                      f"Note: Install Pillow for PNG export:\npip install Pillow")
            except Exception as e:
                messagebox.showerror("Export Error", f"Error exporting image:\n{str(e)}")
    
    def _on_visualize_threats(self):
        """Show threat visualization chart."""
        if not self.canvas.data_blocks:
            messagebox.showwarning("No Data", "Please generate and analyze data first.")
            return
        
        if not MATPLOTLIB_AVAILABLE:
            messagebox.showwarning("Matplotlib Not Available", 
                                 "Matplotlib is not installed.\n\n"
                                 "Install it using: pip install matplotlib")
            return
        
        # Prepare threat data
        threat_data = {}
        for block in self.canvas.data_blocks:
            if block.status == 'Flagged':
                if block.source_ip not in threat_data:
                    threat_data[block.source_ip] = 0
                threat_data[block.source_ip] += 1
        
        if not threat_data:
            messagebox.showinfo("No Threats", "No flagged threats found to visualize.")
            return
        
        # Create visualization window
        viz_window = tk.Toplevel(self.root)
        viz_window.title("📊 Threat Visualization")
        viz_window.geometry("800x600")
        
        fig, ax = plt.subplots(figsize=(8, 6))
        ips = list(threat_data.keys())[:10]  # Top 10
        counts = [threat_data[ip] for ip in ips]
        
        bars = ax.bar(range(len(ips)), counts, color=['#FF6B6B', '#4ECDC4', '#45B7D1', '#FFA07A', '#98D8C8'][:len(ips)])
        ax.set_xlabel('Source IP Address', fontsize=12, fontweight='bold')
        ax.set_ylabel('Number of Flagged Events', fontsize=12, fontweight='bold')
        ax.set_title('Top Threat Sources - Network Security Analysis', fontsize=14, fontweight='bold')
        ax.set_xticks(range(len(ips)))
        ax.set_xticklabels(ips, rotation=45, ha='right')
        ax.grid(axis='y', alpha=0.3, linestyle='--')
        
        for i, bar in enumerate(bars):
            height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2., height,
                   f'{int(height)}', ha='center', va='bottom', fontweight='bold')
        
        plt.tight_layout()
        
        canvas = FigureCanvasTkAgg(fig, viz_window)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
    
    def _on_about(self):
        """Show about dialog."""
        about_text = """🔒 VisualCipherGuard

Interactive Network Encryption & Threat Analysis

Version: 2.0
Author: Senior Python Developer

Features:
• Vectorized XOR Encryption
• Matrix Obfuscation
• Threat Analysis
• Real-time Visualization
• Memory Inspector (Hex/Binary)

Keyboard Shortcuts:
F1 - About
F2 - Settings
F5 - Auto Run
F6 - Visualize Threats
Ctrl+S - Save
Ctrl+O - Load
Ctrl+E - Export
Ctrl+I - Export Image

© 2024 VisualCipherGuard"""
        
        messagebox.showinfo("About VisualCipherGuard", about_text)
    
    def _on_search_change(self, *args):
        """Handle search text change."""
        search_text = self.search_var.get().lower()
        if not search_text or not self.canvas.data_blocks:
            return
        
        # Highlight matching blocks
        for block in self.canvas.data_blocks:
            if (search_text in block.source_ip.lower() or 
                search_text in block.username.lower() or
                search_text in str(block.value).lower()):
                # Could add visual highlighting here
                pass
    
    def _on_export(self):
        """Export security audit to CSV/Excel file with timestamp."""
        if not self.canvas.data_blocks:
            messagebox.showwarning("No Data", "Please generate data first before exporting.")
            return
        
        try:
            export_data = []
            for block in self.canvas.data_blocks:
                export_data.append({
                    'Source_IP': block.source_ip,
                    'Username': block.username,
                    'Payload_Size': block.value,
                    'Encrypted_Payload': block.encrypted_value if block.encrypted_value > 0 else block.value,
                    'Status': block.status,
                    'Is_Encrypted': 'Yes' if block.is_encrypted else 'No'
                })
            
            df = pd.DataFrame(export_data)
            
            from datetime import datetime
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            df['Timestamp'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            column_order = ['Timestamp', 'Source_IP', 'Username', 'Payload_Size', 
                          'Encrypted_Payload', 'Status', 'Is_Encrypted']
            df = df[column_order]
            
            csv_filename = f"security_audit_{timestamp}.csv"
            
            try:
                df.to_csv(csv_filename, index=False, encoding='utf-8-sig')
                messagebox.showinfo("✅ Export Successful", 
                                  f"Security audit exported successfully!\n\n"
                                  f"📁 File: {os.path.abspath(csv_filename)}\n"
                                  f"📊 Records: {len(df)}\n\n"
                                  f"Format: CSV (UTF-8)")
            except Exception as e:
                messagebox.showerror("❌ Export Error", 
                                   f"Error exporting to CSV:\n\n{str(e)}\n\n"
                                   f"Please ensure you have write permissions.")
                return
            
            try:
                excel_filename = f"security_audit_{timestamp}.xlsx"
                df.to_excel(excel_filename, index=False, engine='openpyxl', sheet_name='Security Audit')
                messagebox.showinfo("✅ Export Successful", 
                                  f"Security audit exported successfully!\n\n"
                                  f"📁 CSV: {os.path.abspath(csv_filename)}\n"
                                  f"📁 Excel: {os.path.abspath(excel_filename)}\n"
                                  f"📊 Records: {len(df)}")
            except (ImportError, Exception):
                pass
        
        except Exception as e:
            messagebox.showerror("❌ Export Error", 
                               f"Error exporting security audit:\n\n{str(e)}\n\n"
                               f"Please ensure you have write permissions.")

def main():
    """Main entry point."""
    root = tk.Tk()
    app = VisualCipherGuardApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
