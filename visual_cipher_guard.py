"""
VisualCipherGuard - Interactive Educational Desktop Application

An animated visualization tool that demonstrates the mathematical operations
behind network data encryption and analysis. Uses PySide6 (Qt for Python) for
the GUI and NumPy for data processing.

Author: Senior Python GUI Developer
"""

import sys
import numpy as np
import pandas as pd
from typing import List, Optional, Dict
from enum import Enum
from dataclasses import dataclass
import time
import os

# PySide6 imports - install with: pip install PySide6
# Note: Linter warnings are expected if PySide6 is not installed in IDE environment
try:
    from PySide6.QtWidgets import (  # type: ignore[reportMissingImports]
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QPushButton, QTextEdit, QLabel, QGroupBox, QMessageBox
    )
    from PySide6.QtCore import QTimer, Qt, QPoint, QRect  # type: ignore[reportMissingImports]
    from PySide6.QtGui import QPainter, QColor, QFont, QPen, QBrush, QMouseEvent  # type: ignore[reportMissingImports]
except ImportError:
    print("Error: PySide6 is not installed.")
    print("Please install it using: pip install PySide6")
    print("Or use the tkinter version: python visual_cipher_guard_tkinter.py")
    sys.exit(1)


class AnimationState(Enum):
    """Enumeration of possible animation states in the simulation."""
    IDLE = "idle"
    GENERATING = "generating"
    ENCRYPTING = "encrypting"
    OBFUSCATING = "obfuscating"
    ANALYZING = "analyzing"
    COMPLETE = "complete"


@dataclass
class DataBlock:
    """
    Represents a single data packet/block in the visualization.
    
    Attributes:
        id: Unique identifier for the block
        value: Original payload size value
        encrypted_value: Encrypted value (after XOR)
        status: Security status ('Allow', 'Deny', 'Flagged')
        source_ip: Source IP address for forensics
        username: Username associated with the packet
        x: Current X position on canvas
        y: Current Y position on canvas
        target_x: Target X position for animation
        target_y: Target Y position for animation
        color: Current display color
        is_encrypted: Whether block is currently encrypted
        grid_row: Row position in matrix (if applicable)
        grid_col: Column position in matrix (if applicable)
    """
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
    color: QColor = QColor(0, 255, 0)  # Default green
    is_encrypted: bool = False
    grid_row: int = -1
    grid_col: int = -1


class SimulationCanvas(QWidget):
    """
    Custom QWidget that handles all drawing and animation logic.
    
    This widget uses QPainter to draw the visual representation of data
    encryption and analysis. It manages animation states and transitions
    between different visualization phases.
    
    The animation loop is driven by QTimer, which calls update() at regular
    intervals, triggering paintEvent() to redraw the canvas.
    """
    
    def __init__(self, parent=None):
        """
        Initialize the simulation canvas.
        
        Args:
            parent: Parent widget (optional)
        """
        super().__init__(parent)
        
        # Canvas dimensions and layout
        self.canvas_width = 1000
        self.canvas_height = 600
        self.setMinimumSize(self.canvas_width, self.canvas_height)
        
        # Animation state management
        self.current_state = AnimationState.IDLE
        self.animation_progress = 0.0  # 0.0 to 1.0
        
        # Data storage
        self.data_blocks: List[DataBlock] = []
        self.encryption_keys: List[int] = []
        self.original_data: Optional[pd.DataFrame] = None
        
        # Animation timing
        self.animation_timer = QTimer(self)
        self.animation_timer.timeout.connect(self._update_animation)
        self.animation_speed = 16  # milliseconds (60 FPS)
        
        # Layout constants
        self.block_size = 20
        self.block_spacing = 5
        self.margin = 50
        
        # Color scheme
        self.colors = {
            'allow': QColor(0, 255, 0),      # Green
            'deny': QColor(255, 165, 0),     # Orange
            'flagged': QColor(255, 0, 0),    # Red
            'encrypted': QColor(128, 0, 128), # Purple
            'key': QColor(128, 128, 128),    # Gray
            'background': QColor(20, 20, 40), # Dark blue (radar-like)
            'grid': QColor(100, 100, 150),   # Light blue for grid lines
            'text': QColor(255, 255, 255)    # White
        }
        
        # Animation phase tracking
        self.phase_step = 0
        self.blocks_to_show = 0
        
        # Bins for threat analysis
        self.threat_bin_x = self.canvas_width - 150
        self.safe_bin_x = self.canvas_width - 150
        self.threat_bin_y = 100
        self.safe_bin_y = 300
        
        # Set dark background
        self.setStyleSheet(f"background-color: {self.colors['background'].name()};")
        
        # Mouse tracking for Hex/Binary Inspector
        self.setMouseTracking(True)  # Enable mouse tracking even without button press
        self.hovered_block: Optional[DataBlock] = None
        
        # Performance benchmark results
        self.benchmark_results: Optional[Dict[str, float]] = None
    
    def start_generation(self, num_blocks: int = 100):
        """
        Start the data generation animation.
        
        Args:
            num_blocks: Number of data blocks to generate
        """
        self.current_state = AnimationState.GENERATING
        self.animation_progress = 0.0
        self.phase_step = 0
        self.blocks_to_show = 0
        self.data_blocks.clear()
        
        # Generate random data
        np.random.seed(42)
        statuses = np.random.choice(['Allow', 'Deny', 'Flagged'], 
                                   size=num_blocks, 
                                   p=[0.7, 0.25, 0.05])
        payloads = np.random.randint(0, 10001, size=num_blocks)
        
        # Generate random IP addresses (192.168.1.X format)
        # Vectorized approach: Generate all IPs at once
        ip_octets = np.random.randint(1, 255, size=num_blocks)
        source_ips = [f"192.168.1.{octet}" for octet in ip_octets]
        
        # Generate random usernames (User_XXX format)
        # Vectorized user ID generation
        user_ids = np.random.randint(100, 999, size=num_blocks)
        usernames = [f"User_{user_id}" for user_id in user_ids]
        
        # Store IPs and usernames for forensics export
        self.source_ips = source_ips
        self.usernames = usernames
        
        # Create data blocks
        for i in range(num_blocks):
            block = DataBlock(
                id=i,
                value=int(payloads[i]),
                status=statuses[i],
                source_ip=source_ips[i],
                username=usernames[i]
            )
            
            # Set initial color based on status
            if block.status == 'Allow':
                block.color = self.colors['allow']
            elif block.status == 'Deny':
                block.color = self.colors['deny']
            else:
                block.color = self.colors['flagged']
            
            # Start off-screen to the left
            block.x = -self.block_size
            block.y = self.canvas_height // 2
            block.target_x = self.margin + (i % 20) * (self.block_size + self.block_spacing)
            block.target_y = self.margin + (i // 20) * (self.block_size + self.block_spacing)
            
            self.data_blocks.append(block)
        
        # Store original data for later use
        self.original_data = pd.DataFrame({
            'Payload_Size': payloads,
            'Status': statuses
        })
        
        self.animation_timer.start(self.animation_speed)
    
    def start_encryption(self):
        """
        Start the vectorized XOR encryption animation.
        
        This demonstrates how NumPy performs operations on entire arrays
        simultaneously, rather than iterating element by element.
        
        PERFORMANCE BENCHMARK:
        - Runs both loop-based and vectorized encryption
        - Compares execution times to demonstrate NumPy's efficiency
        - Big O Complexity:
          * Loop: O(n) with Python interpreter overhead per iteration
          * NumPy: O(n) but with optimized C code and SIMD instructions
          * Actual speedup: 100-1000x for large arrays
        """
        if not self.data_blocks:
            return
        
        self.current_state = AnimationState.ENCRYPTING
        self.animation_progress = 0.0
        self.phase_step = 0
        
        # Generate encryption keys (vectorized)
        payload_array = np.array([block.value for block in self.data_blocks])
        self.encryption_keys = np.random.randint(1, 2**31, size=len(self.data_blocks))
        
        # PERFORMANCE BENCHMARK: Compare loop vs vectorized
        # Method 1: Python for loop (O(n) with interpreter overhead)
        start_time = time.perf_counter()
        loop_encrypted = []
        for i in range(len(payload_array)):
            loop_encrypted.append(payload_array[i] ^ self.encryption_keys[i])
        loop_time = (time.perf_counter() - start_time) * 1000  # Convert to milliseconds
        
        # Method 2: NumPy vectorized (O(n) with optimized C/SIMD)
        start_time = time.perf_counter()
        encrypted_values = np.bitwise_xor(payload_array, self.encryption_keys)
        numpy_time = (time.perf_counter() - start_time) * 1000  # Convert to milliseconds
        
        # Calculate speedup
        speedup = loop_time / numpy_time if numpy_time > 0 else float('inf')
        
        # Store benchmark results
        self.benchmark_results = {
            'loop_time': loop_time,
            'numpy_time': numpy_time,
            'speedup': speedup
        }
        
        # Store encrypted values in blocks
        for i, block in enumerate(self.data_blocks):
            block.encrypted_value = int(encrypted_values[i])
        
        # Reset positions for encryption animation
        for block in self.data_blocks:
            block.target_y = block.y  # Keep same Y initially
            block.is_encrypted = False
        
        self.animation_timer.start(self.animation_speed)
    
    def start_obfuscation(self):
        """
        Start the matrix obfuscation animation.
        
        This shows two phases:
        1. Reshape: 1D array becomes 2D grid
        2. Transpose: Grid rows become columns
        """
        if not self.data_blocks:
            return
        
        self.current_state = AnimationState.OBFUSCATING
        self.animation_progress = 0.0
        self.phase_step = 0
        
        # Calculate grid dimensions (square matrix)
        num_blocks = len(self.data_blocks)
        grid_size = int(np.sqrt(num_blocks))
        
        # Set target positions for grid layout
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
            
            # Target position in grid (before transpose)
            block.target_x = start_x + col * (self.block_size + self.block_spacing)
            block.target_y = start_y + row * (self.block_size + self.block_spacing)
        
        self.animation_timer.start(self.animation_speed)
    
    def start_analysis(self):
        """
        Start the threat analysis animation.
        
        Blocks are sorted into bins based on their status.
        """
        if not self.data_blocks:
            return
        
        self.current_state = AnimationState.ANALYZING
        self.animation_progress = 0.0
        self.phase_step = 0
        
        # Set target positions for bins
        for block in self.data_blocks:
            if block.status == 'Flagged':
                # Move to threat bin
                block.target_x = self.threat_bin_x
                block.target_y = self.threat_bin_y + (self.phase_step * (self.block_size + 2))
                block.color = self.colors['flagged']
            else:
                # Move to safe bin
                block.target_x = self.safe_bin_x
                block.target_y = self.safe_bin_y + (self.phase_step * (self.block_size + 2))
                if block.status == 'Allow':
                    block.color = self.colors['allow']
                else:
                    block.color = self.colors['deny']
            
            self.phase_step += 1
        
        self.phase_step = 0
        self.animation_timer.start(self.animation_speed)
    
    def _update_animation(self):
        """
        Update animation progress and block positions.
        
        This method is called by QTimer at regular intervals (60 FPS).
        It updates the animation progress and interpolates block positions
        for smooth movement.
        """
        # Update animation progress
        self.animation_progress += 0.02  # Increment by 2% each frame
        
        if self.current_state == AnimationState.GENERATING:
            # Show blocks appearing one by one
            blocks_to_show = int(self.animation_progress * len(self.data_blocks))
            if blocks_to_show > self.blocks_to_show:
                self.blocks_to_show = blocks_to_show
            
            # Animate blocks moving from left to their positions
            for i, block in enumerate(self.data_blocks[:self.blocks_to_show]):
                # Easing function for smooth animation
                t = min(1.0, (i + 1) / max(1, self.blocks_to_show))
                ease_t = t * t * (3.0 - 2.0 * t)  # Smoothstep function
                
                block.x = -self.block_size + (block.target_x + self.block_size) * ease_t
                block.y = block.target_y
            
            if self.animation_progress >= 1.0:
                self.animation_timer.stop()
                self.current_state = AnimationState.COMPLETE
        
        elif self.current_state == AnimationState.ENCRYPTING:
            # Phase 1: Show key blocks appearing below
            if self.animation_progress < 0.3:
                # Keys appear
                pass
            # Phase 2: Keys move up to merge with data (vectorized operation)
            elif self.animation_progress < 0.7:
                merge_progress = (self.animation_progress - 0.3) / 0.4
                for block in self.data_blocks:
                    # Simulate key merging (visual effect)
                    if merge_progress > 0.5 and not block.is_encrypted:
                        block.is_encrypted = True
                        block.color = self.colors['encrypted']
            # Phase 3: All blocks are encrypted
            else:
                for block in self.data_blocks:
                    block.is_encrypted = True
                    block.color = self.colors['encrypted']
            
            if self.animation_progress >= 1.0:
                self.animation_timer.stop()
                self.current_state = AnimationState.COMPLETE
        
        elif self.current_state == AnimationState.OBFUSCATING:
            # Phase 1: Reshape to grid
            if self.animation_progress < 0.5:
                reshape_progress = self.animation_progress / 0.5
                for block in self.data_blocks:
                    # Interpolate to grid position
                    ease_t = reshape_progress * reshape_progress * (3.0 - 2.0 * reshape_progress)
                    block.x += (block.target_x - block.x) * 0.1 * ease_t
                    block.y += (block.target_y - block.y) * 0.1 * ease_t
            # Phase 2: Transpose (swap rows and columns)
            else:
                transpose_progress = (self.animation_progress - 0.5) / 0.5
                grid_size = int(np.sqrt(len(self.data_blocks)))
                
                for block in self.data_blocks:
                    # Calculate transposed position
                    transposed_col = block.grid_row
                    transposed_row = block.grid_col
                    
                    grid_center_x = self.canvas_width // 2
                    grid_center_y = self.canvas_height // 2
                    grid_width = grid_size * (self.block_size + self.block_spacing)
                    start_x = grid_center_x - grid_width // 2
                    start_y = grid_center_y - grid_width // 2
                    
                    final_x = start_x + transposed_col * (self.block_size + self.block_spacing)
                    final_y = start_y + transposed_row * (self.block_size + self.block_spacing)
                    
                    # Interpolate to transposed position
                    ease_t = transpose_progress * transpose_progress
                    block.x += (final_x - block.x) * 0.15
                    block.y += (final_y - block.y) * 0.15
            
            if self.animation_progress >= 1.0:
                self.animation_timer.stop()
                self.current_state = AnimationState.COMPLETE
        
        elif self.current_state == AnimationState.ANALYZING:
            # Animate blocks moving to bins
            for i, block in enumerate(self.data_blocks):
                # Stagger animation for visual effect
                delay = i * 0.01
                if self.animation_progress > delay:
                    progress = min(1.0, (self.animation_progress - delay) / 0.5)
                    ease_t = progress * progress * (3.0 - 2.0 * progress)
                    
                    block.x += (block.target_x - block.x) * 0.2
                    block.y += (block.target_y - block.y) * 0.2
            
            if self.animation_progress >= 1.5:
                self.animation_timer.stop()
                self.current_state = AnimationState.COMPLETE
        
        # Trigger repaint
        self.update()
    
    def paintEvent(self, event):
        """
        Main drawing function called by Qt whenever the widget needs to be redrawn.
        
        This is where all the visual elements are drawn using QPainter.
        QPainter provides a high-level API for drawing shapes, text, and images.
        
        Args:
            event: QPaintEvent containing information about the area to repaint
        """
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)  # Smooth edges
        
        # Draw background grid (radar-like effect)
        self._draw_background_grid(painter)
        
        # Draw based on current state
        if self.current_state == AnimationState.GENERATING:
            self._draw_generation(painter)
        elif self.current_state == AnimationState.ENCRYPTING:
            self._draw_encryption(painter)
        elif self.current_state == AnimationState.OBFUSCATING:
            self._draw_obfuscation(painter)
        elif self.current_state == AnimationState.ANALYZING:
            self._draw_analysis(painter)
        elif self.current_state == AnimationState.COMPLETE:
            # Draw final state
            if len(self.data_blocks) > 0:
                if self.data_blocks[0].is_encrypted:
                    self._draw_obfuscation(painter)
                else:
                    self._draw_analysis(painter)
        
        # Draw bins for analysis
        if self.current_state in [AnimationState.ANALYZING, AnimationState.COMPLETE]:
            self._draw_bins(painter)
        
        # Draw statistics
        self._draw_statistics(painter)
        
        # Draw performance benchmark if available
        if self.benchmark_results:
            self._draw_benchmark(painter)
        
        # Draw hover highlight
        if self.hovered_block:
            self._draw_hover_highlight(painter, self.hovered_block)
    
    def _draw_background_grid(self, painter: QPainter):
        """
        Draw a subtle grid pattern in the background (radar screen effect).
        
        Args:
            painter: QPainter instance for drawing
        """
        pen = QPen(self.colors['grid'], 1, Qt.DashLine)
        painter.setPen(pen)
        
        # Draw vertical lines
        for x in range(0, self.canvas_width, 50):
            painter.drawLine(x, 0, x, self.canvas_height)
        
        # Draw horizontal lines
        for y in range(0, self.canvas_height, 50):
            painter.drawLine(0, y, self.canvas_width, y)
    
    def _draw_generation(self, painter: QPainter):
        """
        Draw blocks during data generation phase.
        
        Args:
            painter: QPainter instance for drawing
        """
        for block in self.data_blocks[:self.blocks_to_show]:
            self._draw_block(painter, block)
    
    def _draw_encryption(self, painter: QPainter):
        """
        Draw encryption animation showing vectorized XOR operation.
        
        Args:
            painter: QPainter instance for drawing
        """
        # Draw data blocks
        for block in self.data_blocks:
            self._draw_block(painter, block)
        
        # Draw key blocks (below data blocks) during merge phase
        if 0.3 <= self.animation_progress < 0.7:
            key_y_offset = 60
            for i, block in enumerate(self.data_blocks):
                key_x = block.x
                key_y = block.y + key_y_offset
                
                # Draw key block
                key_rect = QRect(int(key_x), int(key_y), 
                               self.block_size, self.block_size)
                painter.fillRect(key_rect, self.colors['key'])
                painter.setPen(QPen(self.colors['text'], 1))
                painter.drawRect(key_rect)
        
        # Draw vectorization indicator
        if 0.3 <= self.animation_progress < 0.7:
            painter.setPen(QPen(self.colors['text'], 2))
            font = QFont("Arial", 14, QFont.Bold)
            painter.setFont(font)
            painter.drawText(50, 50, "VECTORIZED OPERATION: All blocks encrypted simultaneously!")
    
    def _draw_obfuscation(self, painter: QPainter):
        """
        Draw matrix obfuscation (grid formation and transpose).
        
        Args:
            painter: QPainter instance for drawing
        """
        # Draw grid lines if in grid mode
        if self.animation_progress > 0.3:
            grid_size = int(np.sqrt(len(self.data_blocks)))
            if grid_size > 0:
                grid_center_x = self.canvas_width // 2
                grid_center_y = self.canvas_height // 2
                grid_width = grid_size * (self.block_size + self.block_spacing)
                start_x = grid_center_x - grid_width // 2
                start_y = grid_center_y - grid_width // 2
                
                pen = QPen(self.colors['grid'], 1)
                painter.setPen(pen)
                
                # Draw grid lines
                for i in range(grid_size + 1):
                    x = start_x + i * (self.block_size + self.block_spacing)
                    y1 = start_y
                    y2 = start_y + grid_size * (self.block_size + self.block_spacing)
                    painter.drawLine(int(x), int(y1), int(x), int(y2))
                    
                    y = start_y + i * (self.block_size + self.block_spacing)
                    x1 = start_x
                    x2 = start_x + grid_size * (self.block_size + self.block_spacing)
                    painter.drawLine(int(x1), int(y), int(x2), int(y))
        
        # Draw all blocks
        for block in self.data_blocks:
            self._draw_block(painter, block)
    
    def _draw_analysis(self, painter: QPainter):
        """
        Draw threat analysis with blocks moving to bins.
        
        Args:
            painter: QPainter instance for drawing
        """
        for block in self.data_blocks:
            self._draw_block(painter, block)
    
    def _draw_block(self, painter: QPainter, block: DataBlock):
        """
        Draw a single data block.
        
        Args:
            painter: QPainter instance for drawing
            block: DataBlock to draw
        """
        rect = QRect(int(block.x), int(block.y), 
                    self.block_size, self.block_size)
        
        # Fill with block color
        brush = QBrush(block.color)
        painter.fillRect(rect, brush)
        
        # Draw border
        pen = QPen(QColor(255, 255, 255), 1)
        painter.setPen(pen)
        painter.drawRect(rect)
    
    def _draw_bins(self, painter: QPainter):
        """
        Draw threat and safe bins for analysis phase.
        
        Args:
            painter: QPainter instance for drawing
        """
        # Draw threat bin
        threat_rect = QRect(self.threat_bin_x - 30, self.threat_bin_y - 30, 
                          60, 200)
        painter.setPen(QPen(self.colors['flagged'], 2))
        painter.setBrush(QBrush(QColor(255, 0, 0, 50)))  # Semi-transparent
        painter.drawRect(threat_rect)
        
        # Draw safe bin
        safe_rect = QRect(self.safe_bin_x - 30, self.safe_bin_y - 30, 
                        60, 200)
        painter.setPen(QPen(self.colors['allow'], 2))
        painter.setBrush(QBrush(QColor(0, 255, 0, 50)))  # Semi-transparent
        painter.drawRect(safe_rect)
        
        # Draw labels
        font = QFont("Arial", 10, QFont.Bold)
        painter.setFont(font)
        painter.setPen(QPen(self.colors['text']))
        painter.drawText(self.threat_bin_x - 25, self.threat_bin_y - 35, "THREAT")
        painter.drawText(self.safe_bin_x - 20, self.safe_bin_y - 35, "SAFE")
    
    def _draw_statistics(self, painter: QPainter):
        """
        Draw statistics and counters.
        
        Args:
            painter: QPainter instance for drawing
        """
        if not self.data_blocks:
            return
        
        font = QFont("Arial", 12, QFont.Bold)
        painter.setFont(font)
        painter.setPen(QPen(self.colors['text']))
        
        # Count blocks by status
        allow_count = sum(1 for b in self.data_blocks if b.status == 'Allow')
        deny_count = sum(1 for b in self.data_blocks if b.status == 'Deny')
        flagged_count = sum(1 for b in self.data_blocks if b.status == 'Flagged')
        encrypted_count = sum(1 for b in self.data_blocks if b.is_encrypted)
        
        stats_y = 30
        painter.drawText(10, stats_y, f"Total Blocks: {len(self.data_blocks)}")
        painter.drawText(10, stats_y + 20, f"Allow: {allow_count} | Deny: {deny_count} | Flagged: {flagged_count}")
        if encrypted_count > 0:
            painter.drawText(10, stats_y + 40, f"Encrypted: {encrypted_count}")
    
    def _draw_benchmark(self, painter: QPainter):
        """
        Draw performance benchmark results.
        
        Shows comparison between Python loop and NumPy vectorized operations.
        
        Args:
            painter: QPainter instance for drawing
        """
        if not self.benchmark_results:
            return
        
        font = QFont("Arial", 11, QFont.Bold)
        painter.setFont(font)
        
        # Background box for benchmark
        box_x = 10
        box_y = self.canvas_height - 80
        box_width = 500
        box_height = 70
        
        # Semi-transparent background
        painter.fillRect(box_x, box_y, box_width, box_height, QColor(0, 0, 0, 200))
        painter.setPen(QPen(self.colors['text'], 2))
        painter.drawRect(box_x, box_y, box_width, box_height)
        
        # Benchmark text
        loop_time = self.benchmark_results['loop_time']
        numpy_time = self.benchmark_results['numpy_time']
        speedup = self.benchmark_results['speedup']
        
        text_y = box_y + 20
        painter.setPen(QPen(self.colors['text']))
        painter.drawText(box_x + 10, text_y, 
                        f"Loop Time: {loop_time:.3f} ms | NumPy Time: {numpy_time:.3f} ms")
        painter.drawText(box_x + 10, text_y + 25, 
                        f"Speedup: {speedup:.1f}x faster! (Big O: O(n) vs O(n) with SIMD)")
    
    def _draw_hover_highlight(self, painter: QPainter, block: DataBlock):
        """
        Draw highlight around hovered block.
        
        Args:
            painter: QPainter instance for drawing
            block: Block being hovered over
        """
        # Draw highlight rectangle
        highlight_rect = QRect(
            int(block.x - 2), int(block.y - 2),
            self.block_size + 4, self.block_size + 4
        )
        painter.setPen(QPen(QColor(255, 255, 0), 3))  # Yellow highlight
        painter.drawRect(highlight_rect)
    
    def mouseMoveEvent(self, event: QMouseEvent):
        """
        Handle mouse movement for Hex/Binary Inspector.
        
        Detects which block (if any) the mouse is hovering over and emits
        a signal to update the Memory View panel.
        
        Args:
            event: QMouseEvent containing mouse position
        """
        mouse_x = event.position().x()
        mouse_y = event.position().y()
        
        # Check if mouse is over any block
        self.hovered_block = None
        for block in self.data_blocks:
            if (block.x <= mouse_x <= block.x + self.block_size and
                block.y <= mouse_y <= block.y + self.block_size):
                self.hovered_block = block
                break
        
        # Update memory view if app reference exists
        if hasattr(self, 'main_window') and hasattr(self.main_window, 'update_memory_view'):
            if self.hovered_block:
                self.main_window.update_memory_view(self.hovered_block)
            else:
                self.main_window.update_memory_view(None)
        
        self.update()  # Trigger repaint to show/hide highlight


class VisualCipherGuardMainWindow(QMainWindow):
    """
    Main application window containing the GUI layout and controls.
    
    This class handles the overall application structure, button controls,
    and coordinates between the simulation canvas and log display.
    """
    
    def __init__(self):
        """Initialize the main window."""
        super().__init__()
        
        self.setWindowTitle("🔒 VisualCipherGuard - Interactive Encryption Visualization")
        self.setGeometry(100, 100, 1500, 900)
        
        # Set dark theme
        self.setStyleSheet("""
            QMainWindow {
                background-color: #0f0f1f;
            }
            QWidget {
                background-color: #0f0f1f;
                color: #ffffff;
            }
        """)
        
        # Create central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Main horizontal layout (canvas + side panel)
        main_h_layout = QHBoxLayout()
        main_h_layout.setSpacing(10)
        
        # Left side: Main content (vertical)
        left_layout = QVBoxLayout()
        left_layout.setSpacing(10)
        left_layout.setContentsMargins(10, 10, 10, 10)
        
        # Top: Control Panel
        control_panel = self._create_control_panel()
        left_layout.addWidget(control_panel)
        
        # Middle: Simulation Canvas
        self.canvas = SimulationCanvas()
        self.canvas.main_window = self  # Store reference for memory view updates
        left_layout.addWidget(self.canvas, stretch=1)
        
        # Bottom: Log Box
        self.log_box = self._create_log_box()
        left_layout.addWidget(self.log_box)
        
        # Right side: Memory View Panel
        memory_panel = self._create_memory_view_panel()
        main_h_layout.addLayout(left_layout, stretch=3)
        main_h_layout.addWidget(memory_panel, stretch=1)
        
        # Set main layout
        main_layout = QVBoxLayout(central_widget)
        main_layout.addLayout(main_h_layout)
        
        # Connect canvas state changes to log updates
        self.canvas.animation_timer.timeout.connect(self._update_log)
    
    def _create_control_panel(self) -> QWidget:
        """
        Create the control panel with enhanced action buttons.
        
        Returns:
            QWidget: Control panel widget
        """
        panel = QGroupBox("Control Panel")
        panel.setStyleSheet("""
            QGroupBox {
                font-weight: bold;
                font-size: 11pt;
                border: 2px solid #2a2a4a;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 15px;
                background-color: #1a1a2a;
                color: #00aaff;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 8px;
            }
        """)
        layout = QHBoxLayout(panel)
        layout.setSpacing(10)
        layout.setContentsMargins(15, 20, 15, 15)
        
        # Enhanced button style
        button_style = """
            QPushButton {
                background-color: #2a2a4a;
                color: white;
                border: 2px solid #3a3a5a;
                border-radius: 6px;
                padding: 8px 15px;
                font-weight: bold;
                font-size: 10pt;
            }
            QPushButton:hover {
                background-color: #3a3a5a;
                border: 2px solid #4a4a6a;
            }
            QPushButton:pressed {
                background-color: #4a4a6a;
            }
        """
        
        # Button 1: Generate Data
        btn_generate = QPushButton("1️⃣ Generate Data")
        btn_generate.setMinimumHeight(45)
        btn_generate.setStyleSheet(button_style + """
            QPushButton {
                background-color: #2a4a2a;
                border: 2px solid #3a5a3a;
            }
            QPushButton:hover {
                background-color: #3a5a3a;
                border: 2px solid #4a6a4a;
            }
        """)
        btn_generate.clicked.connect(self._on_generate_clicked)
        layout.addWidget(btn_generate)
        
        # Button 2: Encrypt
        btn_encrypt = QPushButton("2️⃣ Encrypt")
        btn_encrypt.setMinimumHeight(45)
        btn_encrypt.setStyleSheet(button_style + """
            QPushButton {
                background-color: #2a2a4a;
                border: 2px solid #3a3a5a;
            }
            QPushButton:hover {
                background-color: #3a3a5a;
                border: 2px solid #4a4a6a;
            }
        """)
        btn_encrypt.clicked.connect(self._on_encrypt_clicked)
        layout.addWidget(btn_encrypt)
        
        # Button 3: Obfuscate
        btn_obfuscate = QPushButton("3️⃣ Obfuscate")
        btn_obfuscate.setMinimumHeight(45)
        btn_obfuscate.setStyleSheet(button_style + """
            QPushButton {
                background-color: #4a2a4a;
                border: 2px solid #5a3a5a;
            }
            QPushButton:hover {
                background-color: #5a3a5a;
                border: 2px solid #6a4a6a;
            }
        """)
        btn_obfuscate.clicked.connect(self._on_obfuscate_clicked)
        layout.addWidget(btn_obfuscate)
        
        # Button 4: Analyze
        btn_analyze = QPushButton("4️⃣ Analyze")
        btn_analyze.setMinimumHeight(45)
        btn_analyze.setStyleSheet(button_style + """
            QPushButton {
                background-color: #4a2a2a;
                border: 2px solid #5a3a3a;
            }
            QPushButton:hover {
                background-color: #5a3a3a;
                border: 2px solid #6a4a4a;
            }
        """)
        btn_analyze.clicked.connect(self._on_analyze_clicked)
        layout.addWidget(btn_analyze)
        
        # Reset button
        btn_reset = QPushButton("🔄 Reset")
        btn_reset.setMinimumHeight(45)
        btn_reset.setStyleSheet(button_style + """
            QPushButton {
                background-color: #4a0000;
                border: 2px solid #5a0000;
            }
            QPushButton:hover {
                background-color: #5a0000;
                border: 2px solid #6a0000;
            }
        """)
        btn_reset.clicked.connect(self._on_reset_clicked)
        layout.addWidget(btn_reset)
        
        # Export button
        btn_export = QPushButton("💾 Export")
        btn_export.setMinimumHeight(45)
        btn_export.setStyleSheet(button_style + """
            QPushButton {
                background-color: #4a4a00;
                border: 2px solid #5a5a00;
            }
            QPushButton:hover {
                background-color: #5a5a00;
                border: 2px solid #6a6a00;
            }
        """)
        btn_export.clicked.connect(self._on_export_clicked)
        layout.addWidget(btn_export)
        
        layout.addStretch()
        
        return panel
    
    def _create_log_box(self) -> QTextEdit:
        """
        Create the enhanced log display box.
        
        Returns:
            QTextEdit: Read-only text box for logging
        """
        log_box = QTextEdit()
        log_box.setReadOnly(True)
        log_box.setMaximumHeight(150)
        log_box.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a1a;
                color: #00ff88;
                font-family: 'Consolas', 'Courier New';
                font-size: 9pt;
                border: 2px solid #2a2a4a;
                border-radius: 6px;
                padding: 8px;
            }
        """)
        log_box.setPlainText("✅ Ready. Click 'Generate Data' to start the simulation.")
        return log_box
    
    def _create_memory_view_panel(self) -> QWidget:
        """
        Create the Memory View panel for Hex/Binary Inspector.
        
        This panel displays low-level representation of data blocks when
        the mouse hovers over them, demonstrating understanding of number systems.
        
        Returns:
            QWidget: Memory View panel widget
        """
        panel = QGroupBox("🔍 Memory Inspector (Hex/Binary)")
        panel.setStyleSheet("""
            QGroupBox {
                font-weight: bold;
                font-size: 11pt;
                border: 2px solid #2a2a4a;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 15px;
                background-color: #1a1a2a;
                color: #00aaff;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 8px;
            }
        """)
        
        layout = QVBoxLayout(panel)
        layout.setSpacing(12)
        layout.setContentsMargins(15, 20, 15, 15)
        
        # Instructions label
        instructions = QLabel("Hover over any block to inspect its values")
        instructions.setStyleSheet("color: #888; font-style: italic; font-size: 9pt;")
        instructions.setWordWrap(True)
        layout.addWidget(instructions)
        
        # Value display style
        value_style = """
            QLabel {
                background-color: #0a0a1a;
                border: 1px solid #2a2a4a;
                border-radius: 4px;
                padding: 8px;
                font-family: 'Consolas', 'Courier New';
                font-weight: bold;
            }
        """
        
        # Decimal display
        self.decimal_label = QLabel("Decimal: --")
        self.decimal_label.setStyleSheet(value_style + "color: #00ff88; font-size: 12pt;")
        layout.addWidget(self.decimal_label)
        
        # Hexadecimal display
        self.hex_label = QLabel("Hexadecimal: --")
        self.hex_label.setStyleSheet(value_style + "color: #00aaff; font-size: 12pt;")
        layout.addWidget(self.hex_label)
        
        # Binary display
        self.binary_label = QLabel("Binary: --")
        self.binary_label.setStyleSheet(value_style + "color: #ffaa00; font-size: 10pt;")
        self.binary_label.setWordWrap(True)
        layout.addWidget(self.binary_label)
        
        # Status display
        self.status_label = QLabel("Status: --")
        self.status_label.setStyleSheet(value_style + "color: #ffffff; font-size: 11pt;")
        layout.addWidget(self.status_label)
        
        # Encrypted value display (if applicable)
        self.encrypted_label = QLabel("Encrypted: --")
        self.encrypted_label.setStyleSheet(value_style + "color: #aa44ff; font-size: 11pt;")
        layout.addWidget(self.encrypted_label)
        
        layout.addStretch()
        
        return panel
    
    def update_memory_view(self, block: Optional[DataBlock]):
        """
        Update the Memory View panel with block information.
        
        This method is called when the mouse hovers over a block,
        displaying its value in different number systems.
        
        Args:
            block: DataBlock being hovered over, or None if no block
        """
        if block is None:
            self.decimal_label.setText("Decimal: --")
            self.hex_label.setText("Hexadecimal: --")
            self.binary_label.setText("Binary: --")
            self.status_label.setText("Status: --")
            self.encrypted_label.setText("Encrypted: --")
            return
        
        # Get the appropriate value (encrypted if available, else original)
        display_value = block.encrypted_value if block.is_encrypted and block.encrypted_value > 0 else block.value
        
        # Decimal representation (with thousand separators)
        self.decimal_label.setText(f"Decimal: {display_value:,}")
        
        # Hexadecimal representation (with 0x prefix)
        hex_value = hex(display_value)
        self.hex_label.setText(f"Hexadecimal: {hex_value}")
        
        # Binary representation (with 0b prefix, formatted for readability)
        binary_str = bin(display_value)
        # Add spaces every 8 bits for readability
        if len(binary_str) > 10:  # More than just "0b" + a few bits
            binary_formatted = binary_str[:2]  # "0b"
            bits = binary_str[2:]
            # Group bits in chunks of 8
            for i in range(0, len(bits), 8):
                binary_formatted += " " + bits[i:i+8]
            self.binary_label.setText(f"Binary: {binary_formatted}")
        else:
            self.binary_label.setText(f"Binary: {binary_str}")
        
        # Status
        self.status_label.setText(f"Status: {block.status}")
        
        # Encrypted value (if different from original)
        if block.is_encrypted and block.encrypted_value != block.value:
            self.encrypted_label.setText(
                f"Encrypted: {block.encrypted_value:,} (0x{hex(block.encrypted_value)[2:].upper()})"
            )
        else:
            self.encrypted_label.setText("Encrypted: --")
    
    def _on_generate_clicked(self):
        """Handle Generate Data button click."""
        self.log_box.setPlainText("Generating network traffic data...\n"
                                 "Creating 100 random network packets with:\n"
                                 "- Random IP addresses\n"
                                 "- Random payload sizes (0-10000 bytes)\n"
                                 "- Security status (Allow/Deny/Flagged)\n\n"
                                 "Animation: Blocks appearing from left to right.")
        self.canvas.start_generation(100)
    
    def _on_encrypt_clicked(self):
        """Handle Encrypt button click."""
        self.log_box.setPlainText("🔐 Executing Vectorized XOR Encryption...\n\n"
                                 "📊 Mathematical Operation:\n"
                                 "   encrypted_data = original_data ^ key\n\n"
                                 "⚡ Key Concept: VECTORIZATION\n"
                                 "   • NumPy performs XOR on entire array simultaneously\n"
                                 "   • All 100 blocks encrypted in one operation\n"
                                 "   • No loops needed - ~100-1000x faster!\n\n"
                                 "✨ Animation: Key blocks merge with data blocks simultaneously.")
        self.canvas.start_encryption()
    
    def _on_obfuscate_clicked(self):
        """Handle Obfuscate button click."""
        self.log_box.setPlainText("🔄 Performing Matrix Obfuscation...\n\n"
                                 "📐 Phase 1: RESHAPE\n"
                                 "   • Converting 1D array (100 elements) to 2D matrix (10x10)\n"
                                 "   • Blocks rearrange from line to grid structure\n\n"
                                 "🔄 Phase 2: TRANSPOSE\n"
                                 "   • Matrix rows become columns\n"
                                 "   • Visual rotation: grid rotates 90 degrees\n"
                                 "   • Mathematical: matrix[i,j] → matrix[j,i]\n\n"
                                 "✨ Animation: Blocks form grid, then transpose.")
        self.canvas.start_obfuscation()
    
    def _on_analyze_clicked(self):
        """Handle Analyze button click."""
        self.log_box.setPlainText("🔍 Analyzing Network Threats...\n\n"
                                 "📋 Process:\n"
                                 "   1. Filter blocks with 'Flagged' status\n"
                                 "   2. Group by source IP address\n"
                                 "   3. Count suspicious activities\n"
                                 "   4. Sort by threat count\n\n"
                                 "✨ Animation: Red blocks → Threat Bin, Green blocks → Safe Bin")
        self.canvas.start_analysis()
    
    def _on_reset_clicked(self):
        """Handle Reset button click."""
        self.canvas.animation_timer.stop()
        self.canvas.current_state = AnimationState.IDLE
        self.canvas.data_blocks.clear()
        self.canvas.animation_progress = 0.0
        self.canvas.blocks_to_show = 0
        self.canvas.benchmark_results = None
        self.log_box.setPlainText("✅ Reset complete. Ready for new simulation.")
        self.canvas.update()
        self.update_memory_view(None)
    
    def _update_log(self):
        """Update log box based on current animation state."""
        state = self.canvas.current_state
        
        if state == AnimationState.GENERATING:
            progress = int(self.canvas.animation_progress * 100)
            self.log_box.append(f"Progress: {progress}% - Generating blocks...")
        elif state == AnimationState.ENCRYPTING:
            if 0.3 <= self.canvas.animation_progress < 0.7:
                self.log_box.append("Vectorized merge in progress - All operations simultaneous!")
        elif state == AnimationState.OBFUSCATING:
            if self.canvas.animation_progress < 0.5:
                self.log_box.append("Reshaping: 1D → 2D matrix transformation...")
            else:
                self.log_box.append("Transposing: Rows ↔ Columns swap...")
        elif state == AnimationState.ANALYZING:
            self.log_box.append("Sorting blocks into threat categories...")
    
    def _on_export_clicked(self):
        """
        Export security audit data to Excel file.
        
        Creates a comprehensive forensics report using pandas DataFrame
        and exports to Excel format with proper headers and formatting.
        
        Error Handling:
        - Uses try/except blocks for file operations
        - Handles missing openpyxl library gracefully
        - Provides user feedback via message boxes
        """
        if not self.canvas.data_blocks:
            QMessageBox.warning(self, "No Data", 
                              "Please generate data first before exporting.")
            return
        
        try:
            # Prepare data for export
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
            
            # Create DataFrame
            df = pd.DataFrame(export_data)
            
            # Add timestamp column
            from datetime import datetime
            df['Timestamp'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            # Reorder columns for better readability
            column_order = ['Timestamp', 'Source_IP', 'Username', 'Payload_Size', 
                          'Encrypted_Payload', 'Status', 'Is_Encrypted']
            df = df[column_order]
            
            # Use timestamp in filename to avoid overwriting
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            csv_filename = f"security_audit_{timestamp}.csv"
            
            # Always export to CSV first (more reliable)
            try:
                df.to_csv(csv_filename, index=False, encoding='utf-8-sig')
                success_msg = f"✅ Security audit exported successfully!\n\n📁 File: {os.path.abspath(csv_filename)}\n📊 Records: {len(df)}\n\nFormat: CSV (UTF-8)"
                QMessageBox.information(self, "Export Successful", success_msg)
            except Exception as e:
                error_msg = f"❌ Error exporting to CSV:\n\n{str(e)}\n\nPlease ensure you have write permissions."
                QMessageBox.critical(self, "Export Error", error_msg)
                return
            
            # Try to also export to Excel if possible
            try:
                excel_filename = f"security_audit_{timestamp}.xlsx"
                df.to_excel(excel_filename, index=False, engine='openpyxl', sheet_name='Security Audit')
                success_msg = f"✅ Security audit exported successfully!\n\n📁 CSV: {os.path.abspath(csv_filename)}\n📁 Excel: {os.path.abspath(excel_filename)}\n📊 Records: {len(df)}"
                QMessageBox.information(self, "Export Successful", success_msg)
            except (ImportError, Exception):
                # Excel export failed, but CSV is already saved - that's okay
                pass
        
        except Exception as e:
            error_msg = f"Error exporting security audit:\n\n{str(e)}\n\nPlease ensure you have write permissions in the current directory."
            QMessageBox.critical(self, "Export Error", error_msg)


def main():
    """
    Main entry point for the application.
    
    Creates the QApplication, instantiates the main window, and starts
    the event loop. The event loop processes user interactions and
    timer events, triggering animations and updates.
    """
    app = QApplication(sys.argv)
    
    # Set application style
    app.setStyle('Fusion')
    
    # Create and show main window
    window = VisualCipherGuardMainWindow()
    window.show()
    
    # Start the event loop
    # This loop continuously processes events (mouse clicks, timer ticks, etc.)
    # and keeps the application running until the user closes it
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

