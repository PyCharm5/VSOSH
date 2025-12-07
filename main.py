"""
Модуль для сравнительного анализа алгоритмов шифрования
и расчета интегральной метрики
"""

import time
import tracemalloc
import statistics
from collections import Counter
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
import math  # Добавлен для log2
from Crypto.Cipher import AES, DES3, Blowfish, ChaCha20
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import hashlib
import os

class CryptoAnalyzer:
    def __init__(self, test_data_sizes=[1024, 10240, 102400]):  # 1KB, 10KB, 100KB
        self.test_data_sizes = test_data_sizes
        self.results = []

        self.test_data = {
            size: os.urandom(size) for size in test_data_sizes
        }

        self.aes_key = get_random_bytes(32) 
        self.des3_key = get_random_bytes(24)
        self.blowfish_key = get_random_bytes(16)  
        self.fernet_key = get_random_bytes(32) 
        self.chacha_key = get_random_bytes(32)

    def measure_performance(self, encrypt_func, decrypt_func, data_size):
        """Измерение производительности алгоритма"""
        data = self.test_data[data_size]

        start_time = time.time()
        tracemalloc.start()

        encrypted_data = encrypt_func(data)

        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        encrypt_time = time.time() - start_time

        start_time = time.time()
        decrypted_data = decrypt_func(encrypted_data)
        decrypt_time = time.time() - start_time

        assert decrypted_data == data, "Ошибка: данные после шифрования/дешифрования не совпадают!"

        return {
            'encrypt_time': encrypt_time,
            'decrypt_time': decrypt_time,
            'memory_peak': peak / 1024, 
            'data_size': data_size,
            'encrypted': encrypted_data  
        }

    def calculate_entropy(self, data):
        """Расчет энтропии шифротекста как меры стойкости"""
        if len(data) == 0:
            return 0

        byte_counts = Counter(data)
        total_bytes = len(data)
        entropy = 0

        for count in byte_counts.values():
            p_x = count / total_bytes
            entropy += -p_x * math.log2(p_x)

        return entropy / 8.0 

    def expert_strength_score(self, algorithm_name, key_size):
        """Экспертная оценка стойкости на основе известных данных"""
        strength_scores = {
            'AES-256': 9.0,
            'ChaCha20': 8.5,
            'Fernet': 8.0, 
            'Blowfish': 6.5,
            '3DES': 6.0
        }

        base_score = strength_scores.get(algorithm_name, 5.0)

        key_size_bonus = min(key_size / 512, 1.0) 

        return (base_score + key_size_bonus) / 10.0 * 10  

    def test_aes(self, data_size):
        def encrypt(data):
            cipher = AES.new(self.aes_key, AES.MODE_CBC)
            ct_bytes = cipher.encrypt(pad(data, AES.block_size))
            return cipher.iv + ct_bytes

        def decrypt(encrypted_data):
            iv = encrypted_data[:16]
            ct = encrypted_data[16:]
            cipher = AES.new(self.aes_key, AES.MODE_CBC, iv)
            return unpad(cipher.decrypt(ct), AES.block_size)

        return self.measure_performance(encrypt, decrypt, data_size)

    def test_3des(self, data_size):
        def encrypt(data):
            cipher = DES3.new(self.des3_key, DES3.MODE_CBC)
            ct_bytes = cipher.encrypt(pad(data, DES3.block_size))
            return cipher.iv + ct_bytes

        def decrypt(encrypted_data):
            iv = encrypted_data[:8]
            ct = encrypted_data[8:]
            cipher = DES3.new(self.des3_key, DES3.MODE_CBC, iv)
            return unpad(cipher.decrypt(ct), DES3.block_size)

        return self.measure_performance(encrypt, decrypt, data_size)

    def test_blowfish(self, data_size):
        def encrypt(data):
            cipher = Blowfish.new(self.blowfish_key, Blowfish.MODE_CBC)
            ct_bytes = cipher.encrypt(pad(data, Blowfish.block_size))
            return cipher.iv + ct_bytes

        def decrypt(encrypted_data):
            iv = encrypted_data[:8]
            ct = encrypted_data[8:]
            cipher = Blowfish.new(self.blowfish_key, Blowfish.MODE_CBC, iv)
            return unpad(cipher.decrypt(ct), Blowfish.block_size)

        return self.measure_performance(encrypt, decrypt, data_size)

    def test_fernet(self, data_size):  
        def encrypt(data):
            cipher = AES.new(self.fernet_key, AES.MODE_CBC) 
            ct_bytes = cipher.encrypt(pad(data, AES.block_size))
            return cipher.iv + ct_bytes

        def decrypt(encrypted_data):
            iv = encrypted_data[:16]
            ct = encrypted_data[16:]
            cipher = AES.new(self.fernet_key, AES.MODE_CBC, iv)
            return unpad(cipher.decrypt(ct), AES.block_size)

        return self.measure_performance(encrypt, decrypt, data_size)

    def test_chacha20(self, data_size):
        def encrypt(data):
            cipher = ChaCha20.new(key=self.chacha_key, nonce=os.urandom(12))  
            return cipher.nonce + cipher.encrypt(data)

        def decrypt(encrypted_data):
            nonce = encrypted_data[:12]
            ct = encrypted_data[12:]
            cipher = ChaCha20.new(key=self.chacha_key, nonce=nonce)
            return cipher.decrypt(ct)

        return self.measure_performance(encrypt, decrypt, data_size)

    def run_comprehensive_test(self):
        """Запуск всестороннего тестирования всех алгоритмов"""
        algorithms = {
            'AES-256': (self.test_aes, 256),
            '3DES': (self.test_3des, 168),
            'Blowfish': (self.test_blowfish, 128),
            'Fernet': (self.test_fernet, 256), 
            'ChaCha20': (self.test_chacha20, 256)
        }

        print("Запуск комплексного тестирования алгоритмов шифрования...")

        for algo_name, (test_func, key_size) in algorithms.items():
            print(f"\nТестирование {algo_name}...")

            for data_size in self.test_data_sizes:
                try:
                    perf_results = test_func(data_size)
                    encrypted = perf_results['encrypted']  

                    entropy_score = self.calculate_entropy(encrypted)

                    strength_score = self.expert_strength_score(algo_name, key_size)

                    result = {
                        'algorithm': algo_name,
                        'data_size': data_size,
                        'encrypt_time_ms': perf_results['encrypt_time'] * 1000,
                        'decrypt_time_ms': perf_results['decrypt_time'] * 1000,
                        'memory_peak_kb': perf_results['memory_peak'],
                        'entropy_score': entropy_score,
                        'strength_score': strength_score,
                        'key_size': key_size
                    }

                    self.results.append(result)
                    print(f"  Размер данных {data_size} байт: OK")
                    print(f"    Время шифрования: {result['encrypt_time_ms']:.4f} мс, Время дешифрования: {result['decrypt_time_ms']:.4f} мс")
                    print(f"    Память: {result['memory_peak_kb']:.2f} КБ, Энтропия: {entropy_score:.4f}, Стойкость: {strength_score:.2f}")

                except Exception as e:
                    print(f"  Ошибка при тестировании {algo_name} на данных {data_size}: {e}")

        return self.results

    def calculate_ipesh_metric(self, results_df, scenario_weights):
        """
        Расчет интегральной метрики

        scenario_weights: словарь с весами для сценария
        {'speed': 0.x, 'memory': 0.x, 'strength': 0.x}
        """
        normalized_df = results_df.copy()

        for column in ['encrypt_time_ms', 'memory_peak_kb']:
            min_val = normalized_df[column].min()
            max_val = normalized_df[column].max()
            if max_val > min_val:
                normalized_df[f'{column}_norm'] = 1 - (normalized_df[column] - min_val) / (max_val - min_val)
            else:
                normalized_df[f'{column}_norm'] = 1.0 

        for column in ['strength_score', 'entropy_score']:
            min_val = normalized_df[column].min()
            max_val = normalized_df[column].max()
            if max_val > min_val:
                normalized_df[f'{column}_norm'] = (normalized_df[column] - min_val) / (max_val - min_val)
            else:
                normalized_df[f'{column}_norm'] = 1.0

        speed_weight = scenario_weights.get('speed', 0.34)
        memory_weight = scenario_weights.get('memory', 0.33)
        strength_weight = scenario_weights.get('strength', 0.33)

        normalized_df['ipesh_score'] = (
            normalized_df['encrypt_time_ms_norm'] * speed_weight +
            normalized_df['memory_peak_kb_norm'] * memory_weight +
            (normalized_df['strength_score_norm'] * 0.7 + normalized_df['entropy_score_norm'] * 0.3) * strength_weight
        ) * 10 

        return normalized_df

    def visualize_results(self, results_df):
        """Визуализация результатов анализа"""
        fig, axes = plt.subplots(2, 2, figsize=(15, 12))

        speed_data = results_df.pivot(index='algorithm', columns='data_size', values='encrypt_time_ms')
        speed_data.plot(kind='bar', ax=axes[0,0], title='Скорость шифрования (мс)')
        axes[0,0].set_ylabel('Время (мс)')
        axes[0,0].tick_params(axis='x', rotation=45)

        memory_data = results_df.pivot(index='algorithm', columns='data_size', values='memory_peak_kb')
        memory_data.plot(kind='bar', ax=axes[0,1], title='Пиковое использование памяти (КБ)')
        axes[0,1].set_ylabel('Память (КБ)')
        axes[0,1].tick_params(axis='x', rotation=45)

        strength_data = results_df.groupby('algorithm')['strength_score'].mean()
        strength_data.plot(kind='bar', ax=axes[1,0], title='Экспертная оценка стойкости')
        axes[1,0].set_ylabel('Баллы стойкости (0-10)')
        axes[1,0].tick_params(axis='x', rotation=45)

        scenarios = {
            'Сервер': {'speed': 0.5, 'memory': 0.2, 'strength': 0.3},
            'IoT': {'speed': 0.3, 'memory': 0.5, 'strength': 0.2},
            'Хранение': {'speed': 0.2, 'memory': 0.3, 'strength': 0.5}
        }

        ipesh_comparison = {}
        for scenario_name, weights in scenarios.items():
            scored_df = self.calculate_ipesh_metric(results_df, weights)
            ipesh_comparison[scenario_name] = scored_df.groupby('algorithm')['ipesh_score'].mean()

        ipesh_df = pd.DataFrame(ipesh_comparison)
        ipesh_df.plot(kind='bar', ax=axes[1,1], title='Сравнение по сценариям')
        axes[1,1].set_ylabel('Балл (0-10)')
        axes[1,1].tick_params(axis='x', rotation=45)
        axes[1,1].legend(title='Сценарии')

        plt.tight_layout()
        plt.savefig('crypto_analysis_results.png', dpi=300, bbox_inches='tight')
        plt.show()

        return ipesh_df

    def generate_report(self, results_df):
        """Генерация итогового отчета"""
        report = {
            'summary': f"Протестировано алгоритмов: {results_df['algorithm'].nunique()}",
            'total_tests': len(results_df),
            'best_per_algorithm': {}
        }

        algorithms = results_df['algorithm'].unique()

        for algo in algorithms:
            algo_data = results_df[results_df['algorithm'] == algo]
            report['best_per_algorithm'][algo] = {
                'avg_speed_ms': algo_data['encrypt_time_ms'].mean(),
                'avg_memory_kb': algo_data['memory_peak_kb'].mean(),
                'avg_strength': algo_data['strength_score'].mean()
            }

        return report

def main():
    """Основная функция для запуска анализа"""
    print("=== СИСТЕМА АНАЛИЗА АЛГОРИТМОВ ШИФРОВАНИЯ ===")

    analyzer = CryptoAnalyzer(test_data_sizes=[1024000, 10240000, 102400000, 1024000000])

    results = analyzer.run_comprehensive_test()

    if not results:
        print("Не удалось получить результаты тестирования")
        return

    results_df = pd.DataFrame(results)

    ipesh_scores = analyzer.visualize_results(results_df)

    report = analyzer.generate_report(results_df)

    results_df.to_csv('crypto_benchmark_results.csv', index=False)
    ipesh_scores.to_csv('ipesh_scores.csv')

    print("\n=== РЕЗУЛЬТАТЫ АНАЛИЗА ===")
    print(f"Протестировано алгоритмов: {report['summary']}")
    print(f"Всего тестов: {report['total_tests']}")

    print("\nИтоговые баллы по сценариям:")
    print(ipesh_scores)

    print("\nСредние показатели по алгоритмам:")
    for algo, stats in report['best_per_algorithm'].items():
        print(f"{algo}: Скорость {stats['avg_speed_ms']:.4f} мс, Память {stats['avg_memory_kb']:.2f} КБ, Стойкость {stats['avg_strength']:.2f}")

    print("\nРезультаты сохранены в файлы:")
    print("- crypto_benchmark_results.csv")
    print("- ipesh_scores.csv")
    print("- crypto_analysis_results.png")

if __name__ == "__main__":
    main()
