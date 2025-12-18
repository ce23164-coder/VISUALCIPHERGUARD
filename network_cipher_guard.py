"""
NetworkCipherGuard - A Comprehensive Cybersecurity Simulation System

This module implements a cybersecurity system that:
- Generates and manages network traffic logs
- Encrypts sensitive data using vectorized operations
- Performs matrix-based obfuscation
- Analyzes and visualizes security threats

Author: Senior Python Engineer & Cybersecurity Analyst
"""

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from typing import Tuple, Optional
import time
import warnings
import sys
import io

# Fix encoding for Windows console
if sys.platform == 'win32':
    try:
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
    except:
        pass

warnings.filterwarnings('ignore')


class NetworkCipherGuard:
    """
    A comprehensive cybersecurity simulation system that handles network logs,
    encrypts sensitive data using matrix operations, and analyzes threats.
    
    This class demonstrates:
    - Vectorized operations using NumPy for performance
    - Data management using Pandas
    - Matrix operations for encryption/obfuscation
    - Threat analysis and visualization
    
    Attributes:
        seed (int): Random seed for reproducibility
        traffic_df (pd.DataFrame): DataFrame storing network traffic logs
        encryption_key (np.ndarray): Key used for XOR encryption
        obfuscated_matrix (np.ndarray): Matrix representation of obfuscated data
    """
    
    def __init__(self, seed: int = 42) -> None:
        """
        Initialize the NetworkCipherGuard system.
        
        Args:
            seed: Random seed for reproducibility. Defaults to 42.
            
        Example:
            >>> guard = NetworkCipherGuard(seed=42)
            >>> guard.traffic_df is None
            True
        """
        self.seed = seed
        np.random.seed(self.seed)
        
        # Initialize attributes
        self.traffic_df: Optional[pd.DataFrame] = None
        self.encryption_key: Optional[np.ndarray] = None
        self.obfuscated_matrix: Optional[np.ndarray] = None
        
        print(f"NetworkCipherGuard initialized with seed: {self.seed}")
    
    def generate_traffic(self, rows: int = 100) -> pd.DataFrame:
        """
        Generate synthetic network traffic data.
        
        This method creates a Pandas DataFrame representing network traffic logs
        with realistic attributes including source IPs, usernames, payload sizes,
        and security status.
        
        Mathematical Approach:
        - Uses np.random.choice for categorical data (Status)
        - Uses np.random.randint for numerical data (Payload_Size, IP octets)
        - Vectorized generation for performance
        
        Args:
            rows: Number of traffic log entries to generate. Defaults to 100.
            
        Returns:
            pd.DataFrame: DataFrame containing network traffic logs with columns:
                - Source_IP: Random IP addresses (192.168.1.X format)
                - Username: Random user identifiers (User_XXX format)
                - Payload_Size: Random integers (0-10000 bytes)
                - Status: Security status ('Allow', 'Deny', 'Flagged')
                
        Example:
            >>> guard = NetworkCipherGuard()
            >>> df = guard.generate_traffic(rows=50)
            >>> len(df)
            50
            >>> 'Source_IP' in df.columns
            True
        """
        print(f"\n{'='*60}")
        print(f"Generating {rows} network traffic log entries...")
        print(f"{'='*60}")
        
        # Generate random IP addresses (192.168.1.X format)
        # Vectorized approach: Generate all IPs at once
        ip_octets = np.random.randint(1, 255, size=rows)
        source_ips = [f"192.168.1.{octet}" for octet in ip_octets]
        
        # Generate random usernames (User_XXX format)
        # Vectorized user ID generation
        user_ids = np.random.randint(100, 999, size=rows)
        usernames = [f"User_{user_id}" for user_id in user_ids]
        
        # Generate payload sizes (0-10000 bytes)
        # Using uniform distribution for realistic data
        payload_sizes = np.random.randint(0, 10001, size=rows)
        
        # Generate security status with weighted probabilities
        # Higher probability for 'Allow', lower for 'Flagged' (realistic scenario)
        status_options = ['Allow', 'Deny', 'Flagged']
        status_probs = [0.7, 0.25, 0.05]  # 70% Allow, 25% Deny, 5% Flagged
        statuses = np.random.choice(status_options, size=rows, p=status_probs)
        
        # Create DataFrame using vectorized operations
        self.traffic_df = pd.DataFrame({
            'Source_IP': source_ips,
            'Username': usernames,
            'Payload_Size': payload_sizes,
            'Status': statuses
        })
        
        print(f"✓ Traffic generation complete!")
        print(f"  - Total entries: {len(self.traffic_df)}")
        print(f"  - Status distribution:")
        print(f"    * Allow: {sum(self.traffic_df['Status'] == 'Allow')}")
        print(f"    * Deny: {sum(self.traffic_df['Status'] == 'Deny')}")
        print(f"    * Flagged: {sum(self.traffic_df['Status'] == 'Flagged')}")
        
        return self.traffic_df
    
    def encrypt_payload_xor(self) -> pd.DataFrame:
        """
        Encrypt payload data using vectorized XOR operation.
        
        This method demonstrates high-performance encryption using NumPy's
        vectorized operations. XOR encryption is symmetric and fast.
        
        Mathematical Foundation:
        - XOR (^) is a bitwise operation: A ^ B = C, then C ^ B = A
        - Vectorized operations process entire arrays simultaneously
        - Performance: O(n) time complexity with vectorization vs O(n) with loops
          but with much better constant factors due to SIMD operations
        
        Algorithm:
        1. Extract Payload_Size column as NumPy array
        2. Generate random encryption key of same length
        3. Perform element-wise XOR: Encrypted = Payload ^ Key
        4. Store encrypted data and key
        
        Returns:
            pd.DataFrame: DataFrame with added 'Encrypted_Payload' column
            
        Raises:
            ValueError: If traffic data hasn't been generated yet
            
        Example:
            >>> guard = NetworkCipherGuard()
            >>> guard.generate_traffic(rows=10)
            >>> df = guard.encrypt_payload_xor()
            >>> 'Encrypted_Payload' in df.columns
            True
        """
        if self.traffic_df is None:
            raise ValueError("Traffic data must be generated first. Call generate_traffic()")
        
        print(f"\n{'='*60}")
        print("Encrypting payload data using vectorized XOR...")
        print(f"{'='*60}")
        
        # Start timing for performance demonstration
        start_time = time.time()
        
        # Extract Payload_Size as NumPy array for vectorized operations
        # This is much faster than iterating row by row
        payload_array = self.traffic_df['Payload_Size'].values
        
        # Generate encryption key: random integers in range [1, 2^31-1]
        # Same length as payload for element-wise operations
        self.encryption_key = np.random.randint(1, 2**31, size=len(payload_array))
        
        # Vectorized XOR encryption
        # NumPy performs this operation in parallel using SIMD instructions
        # Each element: encrypted[i] = payload[i] ^ key[i]
        encrypted_payload = payload_array ^ self.encryption_key
        
        # Store encrypted data in DataFrame
        self.traffic_df['Encrypted_Payload'] = encrypted_payload
        
        # Calculate encryption time
        encryption_time = time.time() - start_time
        
        print(f"✓ Encryption complete!")
        print(f"  - Method: Vectorized XOR (Bitwise)")
        print(f"  - Entries encrypted: {len(payload_array)}")
        print(f"  - Time taken: {encryption_time:.6f} seconds")
        print(f"  - Throughput: {len(payload_array)/encryption_time:.0f} encryptions/second")
        print(f"  - Speed advantage: Vectorized operations are ~100-1000x faster than loops")
        
        return self.traffic_df
    
    def matrix_obfuscation(self) -> np.ndarray:
        """
        Perform matrix-based obfuscation using linear algebra operations.
        
        This method demonstrates matrix operations for data obfuscation:
        - Reshaping 1D data into 2D matrix
        - Matrix transpose for scrambling
        - Linear algebra concepts in cybersecurity
        
        Mathematical Foundation:
        - Matrix Transpose: If A is m×n, then A^T is n×m
        - Transpose property: (A^T)^T = A (reversible operation)
        - Reshaping: Converting 1D array of size n to 2D matrix of size √n × √n
        
        Algorithm:
        1. Extract encrypted payload as 1D array
        2. Calculate matrix dimensions (square matrix if possible)
        3. Reshape to 2D matrix
        4. Apply transpose operation
        5. Store obfuscated matrix
        
        Returns:
            np.ndarray: Obfuscated 2D matrix
            
        Raises:
            ValueError: If encryption hasn't been performed yet
            
        Example:
            >>> guard = NetworkCipherGuard()
            >>> guard.generate_traffic(rows=100)
            >>> guard.encrypt_payload_xor()
            >>> matrix = guard.matrix_obfuscation()
            >>> matrix.shape
            (10, 10)
        """
        if self.traffic_df is None or 'Encrypted_Payload' not in self.traffic_df.columns:
            raise ValueError("Data must be encrypted first. Call encrypt_payload_xor()")
        
        print(f"\n{'='*60}")
        print("Performing matrix-based obfuscation...")
        print(f"{'='*60}")
        
        # Extract encrypted payload as NumPy array
        encrypted_data = self.traffic_df['Encrypted_Payload'].values
        data_length = len(encrypted_data)
        
        # Calculate matrix dimensions
        # Find the largest perfect square <= data_length
        matrix_size = int(np.sqrt(data_length))
        matrix_elements = matrix_size * matrix_size
        
        if matrix_elements < data_length:
            # If not perfect square, pad with zeros
            print(f"  ⚠ Warning: {data_length} is not a perfect square")
            print(f"  Reshaping to {matrix_size}x{matrix_size} matrix (using first {matrix_elements} elements)")
            encrypted_data = encrypted_data[:matrix_elements]
        else:
            print(f"  ✓ Perfect square: {data_length} = {matrix_size}²")
        
        # Reshape 1D array to 2D matrix
        # This reorganizes data into rows and columns
        matrix = encrypted_data.reshape(matrix_size, matrix_size)
        
        print(f"  - Original shape: ({data_length},)")
        print(f"  - Reshaped to: {matrix.shape}")
        
        # Matrix Transpose Operation
        # Transpose swaps rows and columns: matrix[i,j] -> matrix[j,i]
        # This scrambles the data order while maintaining reversibility
        self.obfuscated_matrix = matrix.T
        
        print(f"  - After transpose: {self.obfuscated_matrix.shape}")
        print(f"  ✓ Matrix obfuscation complete!")
        
        # Display first few rows of obfuscated matrix
        print(f"\n  First 5 rows of obfuscated matrix:")
        print(f"  {self.obfuscated_matrix[:5, :5]}")
        
        return self.obfuscated_matrix
    
    def decrypt_payload(self) -> bool:
        """
        Decrypt the encrypted payload and verify integrity.
        
        This method demonstrates the reversibility of XOR encryption:
        - XOR is symmetric: (A ^ B) ^ B = A
        - Verifies data integrity by comparing decrypted values with originals
        
        Mathematical Proof:
        - Encryption: C = P ^ K (where P=Plaintext, K=Key, C=Ciphertext)
        - Decryption: P = C ^ K (because (P ^ K) ^ K = P ^ (K ^ K) = P ^ 0 = P)
        - XOR properties: A ^ A = 0, A ^ 0 = A, (A ^ B) ^ B = A
        
        Returns:
            bool: True if decryption is successful and data integrity is verified
            
        Raises:
            ValueError: If encryption hasn't been performed yet
            
        Example:
            >>> guard = NetworkCipherGuard()
            >>> guard.generate_traffic(rows=10)
            >>> guard.encrypt_payload_xor()
            >>> guard.decrypt_payload()
            True
        """
        if self.traffic_df is None or 'Encrypted_Payload' not in self.traffic_df.columns:
            raise ValueError("Data must be encrypted first. Call encrypt_payload_xor()")
        
        if self.encryption_key is None:
            raise ValueError("Encryption key not found. Encryption may have failed.")
        
        print(f"\n{'='*60}")
        print("Decrypting payload and verifying integrity...")
        print(f"{'='*60}")
        
        # Extract encrypted payload
        encrypted_payload = self.traffic_df['Encrypted_Payload'].values
        
        # Decrypt using XOR (symmetric operation)
        # Vectorized decryption: decrypted[i] = encrypted[i] ^ key[i]
        decrypted_payload = encrypted_payload ^ self.encryption_key
        
        # Get original payload for comparison
        original_payload = self.traffic_df['Payload_Size'].values
        
        # Verify integrity: Check if all values match
        # Using np.array_equal for efficient comparison
        integrity_check = np.array_equal(decrypted_payload, original_payload)
        
        if integrity_check:
            print(f"✓ Decryption successful!")
            print(f"  - All {len(decrypted_payload)} entries decrypted correctly")
            print(f"  - Data integrity: VERIFIED")
            print(f"  - Mathematical proof: XOR reversibility confirmed")
            
            # Store decrypted data for reference
            self.traffic_df['Decrypted_Payload'] = decrypted_payload
            
            return True
        else:
            # Find mismatches for debugging
            mismatches = np.where(decrypted_payload != original_payload)[0]
            print(f"✗ Decryption failed!")
            print(f"  - Mismatches found: {len(mismatches)}")
            print(f"  - First mismatch at index: {mismatches[0] if len(mismatches) > 0 else 'N/A'}")
            return False
    
    def analyze_threats(self, top_n: int = 5) -> pd.DataFrame:
        """
        Analyze network threats and generate visualization.
        
        This method identifies suspicious network activity by:
        - Filtering flagged traffic entries
        - Grouping by source IP to count threats
        - Visualizing top threat sources
        
        Statistical Approach:
        - Uses Pandas groupby for efficient aggregation
        - Counts occurrences per IP address
        - Sorts by threat count (descending)
        
        Args:
            top_n: Number of top threat sources to display. Defaults to 5.
            
        Returns:
            pd.DataFrame: DataFrame containing threat analysis results
            
        Raises:
            ValueError: If traffic data hasn't been generated yet
            
        Example:
            >>> guard = NetworkCipherGuard()
            >>> guard.generate_traffic(rows=100)
            >>> threats = guard.analyze_threats()
            >>> len(threats) <= 5
            True
        """
        if self.traffic_df is None:
            raise ValueError("Traffic data must be generated first. Call generate_traffic()")
        
        print(f"\n{'='*60}")
        print("Analyzing network threats...")
        print(f"{'='*60}")
        
        # Filter flagged traffic entries
        # Using boolean indexing for efficient filtering
        flagged_traffic = self.traffic_df[self.traffic_df['Status'] == 'Flagged']
        
        if len(flagged_traffic) == 0:
            print("  ⚠ No flagged traffic found in the dataset")
            print("  (This is normal with low probability of 'Flagged' status)")
            return pd.DataFrame()
        
        print(f"  - Total flagged entries: {len(flagged_traffic)}")
        
        # Group by Source_IP and count occurrences
        # This identifies which IPs are most suspicious
        threat_analysis = flagged_traffic.groupby('Source_IP').size().reset_index(name='Threat_Count')
        
        # Sort by threat count (descending) and get top N
        threat_analysis = threat_analysis.sort_values('Threat_Count', ascending=False).head(top_n)
        
        print(f"  - Unique suspicious IPs: {len(threat_analysis)}")
        print(f"\n  Top {len(threat_analysis)} Threat Sources:")
        for idx, row in threat_analysis.iterrows():
            print(f"    {row['Source_IP']}: {row['Threat_Count']} flagged events")
        
        # Generate visualization
        self._visualize_threats(threat_analysis)
        
        return threat_analysis
    
    def _visualize_threats(self, threat_data: pd.DataFrame) -> None:
        """
        Generate bar chart visualization of network threats.
        
        This is a private helper method for visualization.
        
        Args:
            threat_data: DataFrame containing threat analysis results
        """
        if len(threat_data) == 0:
            print("  ⚠ No data to visualize")
            return
        
        print(f"\n  Generating threat visualization...")
        
        # Create figure with appropriate size
        plt.figure(figsize=(10, 6))
        
        # Create bar chart
        bars = plt.bar(range(len(threat_data)), 
                      threat_data['Threat_Count'].values,
                      color=['#FF6B6B', '#4ECDC4', '#45B7D1', '#FFA07A', '#98D8C8'][:len(threat_data)],
                      edgecolor='black',
                      linewidth=1.5)
        
        # Customize chart
        plt.xlabel('Source IP Address', fontsize=12, fontweight='bold')
        plt.ylabel('Number of Flagged Events', fontsize=12, fontweight='bold')
        plt.title('Top Threat Sources - Network Security Analysis', 
                 fontsize=14, fontweight='bold', pad=20)
        plt.xticks(range(len(threat_data)), 
                  threat_data['Source_IP'].values, 
                  rotation=45, 
                  ha='right')
        plt.grid(axis='y', alpha=0.3, linestyle='--')
        
        # Add value labels on bars
        for i, bar in enumerate(bars):
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height,
                    f'{int(height)}',
                    ha='center', va='bottom', fontweight='bold')
        
        plt.tight_layout()
        
        # Display plot
        print(f"  ✓ Visualization complete!")
        print(f"  - Chart displayed in new window")
        plt.show()


def main():
    """
    Main execution block demonstrating the NetworkCipherGuard pipeline.
    
    This function:
    1. Instantiates the NetworkCipherGuard class
    2. Runs the complete pipeline:
       - Generate network traffic data
       - Encrypt sensitive payloads
       - Perform matrix obfuscation
       - Decrypt and verify integrity
       - Analyze and visualize threats
    3. Ensures all operations complete successfully
    """
    print("="*60)
    print("NetworkCipherGuard - Cybersecurity Simulation System")
    print("="*60)
    print("\nInitializing system...")
    
    # Instantiate the class
    guard = NetworkCipherGuard(seed=42)
    
    try:
        # Pipeline Step 1: Generate Traffic Data
        guard.generate_traffic(rows=100)
        
        # Pipeline Step 2: Encrypt Payloads
        guard.encrypt_payload_xor()
        
        # Pipeline Step 3: Matrix Obfuscation
        guard.matrix_obfuscation()
        
        # Pipeline Step 4: Decrypt and Verify
        decryption_success = guard.decrypt_payload()
        
        if not decryption_success:
            print("\n⚠ Warning: Decryption verification failed!")
            return
        
        # Pipeline Step 5: Analyze Threats
        threat_report = guard.analyze_threats(top_n=5)
        
        # Final Summary
        print(f"\n{'='*60}")
        print("Pipeline Execution Summary")
        print(f"{'='*60}")
        print("✓ Traffic generation: Complete")
        print("✓ Encryption: Complete")
        print("✓ Matrix obfuscation: Complete")
        print("✓ Decryption & verification: Complete")
        print("✓ Threat analysis: Complete")
        print(f"\n{'='*60}")
        print("NetworkCipherGuard pipeline executed successfully!")
        print(f"{'='*60}\n")
        
    except Exception as e:
        print(f"\n✗ Error during pipeline execution: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()

