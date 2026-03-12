const express = require('express');
const cors = require('cors');
require('dotenv').config();

const pool = require('./config/db');
const bcrypt = require('bcrypt');

const app = express();

app.use(cors());
app.use(express.json());

app.get('/', async (req, res) => {
    try {
        const conn = await pool.getConnection();
        await conn.query("SELECT 1");
        conn.release();
        res.send('✅ Conectado a MariaDB correctamente');
    } catch (error) {
        res.status(500).send('❌ Error conectando a la base de datos');
    }
});

app.post('/register', async (req, res) => {
    const { nombre, email, password } = req.body;

    try {
        const hashedPassword = await bcrypt.hash(password, 10);

        const conn = await pool.getConnection();
        await conn.query(
            "INSERT INTO usuarios (nombre, email, password) VALUES (?, ?, ?)",
            [nombre, email, hashedPassword]
        );
        conn.release();

        res.json({ message: "Usuario registrado correctamente" });

    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});
app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    try {
        const conn = await pool.getConnection();

        const rows = await conn.query(
            "SELECT * FROM usuarios WHERE email = ?",
            [email]
        );

        conn.release();

        if (rows.length === 0) {
            return res.status(401).json({ message: "Usuario no encontrado" });
        }

        const user = rows[0];

        const passwordMatch = await bcrypt.compare(password, user.password);

        if (!passwordMatch) {
            return res.status(401).json({ message: "Contraseña incorrecta" });
        }

        res.json({ message: "Login exitoso", user: user.nombre });

    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});
app.post('/reset-password', async (req, res) => {

    const { email, newPassword } = req.body;

    try {

        const conn = await pool.getConnection();

        const rows = await conn.query(
            "SELECT * FROM usuarios WHERE email = ?",
            [email]
        );

        if (rows.length === 0) {
            conn.release();
            return res.status(404).json({ message: "Correo no encontrado" });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);

        await conn.query(
            "UPDATE usuarios SET password = ? WHERE email = ?",
            [hashedPassword, email]
        );

        conn.release();

        res.json({ message: "Contraseña actualizada correctamente" });

    } catch (error) {
        res.status(500).json({ error: error.message });
    }

});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`Servidor corriendo en puerto ${PORT}`);
});