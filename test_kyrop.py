import unittest
import requests
import hashlib
import secrets
import time


adres = 'http://127.0.0.1:8000'


class TestKyrop(unittest.TestCase):
    def setUp(self):
        self.log = 'tester_' + secrets.token_hex(8)
        self.parol = 'Pass123'
        self.dann = {'username': self.log, 'password': self.parol}
        self.regist = requests.post(adres + '/register', json=self.dann, timeout=10)
        self.assertEqual(self.regist.status_code, 200, self.regist.text)
        self.kluch = self.regist.json()['api_key']

    def zagolovki(self, param):
        vremya = str(int(time.time() * 1000))
        nonce = secrets.token_hex(16)
        ryadok = ''
        for el in param:
            if el is not None:
                ryadok += str(el)
        ryadok += vremya + nonce + self.kluch
        token = hashlib.md5(ryadok.encode()).hexdigest()
        return {'Authorization': token, 'vremya': vremya, 'nonce': nonce}

    def test_regist(self):
        dann = self.regist.json()
        self.assertEqual(dann['message'], 'регистрация прошла успешно')
        self.assertIn('user_id', dann)
        self.assertIn('api_key', dann)

    def test_avtoriz(self):
        otvet = requests.post(adres + '/auto', json=self.dann, timeout=10)
        self.assertEqual(otvet.status_code, 200, otvet.text)
        dann = otvet.json()
        self.assertEqual(dann['message'], 'успешная авторизация')
        self.assertIn('api_key', dann)
        self.assertNotEqual(dann['api_key'], self.kluch)

    def test_shifr(self):
        slovo = 'HELP'
        matr = [[3, 3], [2, 5]]
        bukvy = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        dann = {'text': slovo, 'matrica': matr, 'bukvy': bukvy}
        headers = self.zagolovki([slovo, matr, bukvy])
        otvet = requests.post(adres + '/encrypt', json=dann,
                              headers=headers, timeout=10)
        self.assertEqual(otvet.status_code, 200, otvet.text)
        self.assertEqual(otvet.json()['zashifrovannyj_tekst'], 'HIAT')
        self.assertEqual(otvet.json()['matrica'], matr)

    def test_rasshifr(self):
        slovo = 'HIAT'
        matr = [[3, 3], [2, 5]]
        bukvy = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        dann = {'text': slovo, 'matrica': matr, 'bukvy': bukvy}
        headers = self.zagolovki([slovo, matr, bukvy])
        otvet = requests.post(adres + '/decrypt', json=dann,
                              headers=headers, timeout=10)
        self.assertEqual(otvet.status_code, 200, otvet.text)
        self.assertEqual(otvet.json()['rasshifrovannyj_tekst'], 'HELP')

    def test_smena_parol(self):
        novy_parol = 'NewPass789'
        dann = {'stary_parol': self.parol, 'novy_parol': novy_parol}
        headers = self.zagolovki([self.parol, novy_parol])
        otvet = requests.patch(adres + '/password', json=dann,
                              headers=headers, timeout=10)
        self.assertEqual(otvet.status_code, 200, otvet.text)
        self.assertEqual(otvet.json()['message'], 'пароль изменен')

        otvet = requests.post(adres + '/auto', json=self.dann, timeout=10)
        self.assertEqual(otvet.status_code, 401, otvet.text)
        dann = {'username': self.log, 'password': novy_parol}
        otvet = requests.post(adres + '/auto', json=dann, timeout=10)
        self.assertEqual(otvet.status_code, 200, otvet.text)


if __name__ == '__main__':
    unittest.main(argv=['test_kyrop.py'], verbosity=2, exit=False)
