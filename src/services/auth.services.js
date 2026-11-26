const becrypt=require('bcrypt');
const jwt=require('jsonwebtoken');
const config = require('../config');
const userRepository = require('../repositories/user.repository');
const userService = require('../services/user.service');
const Apperror = require('../utils/AppError');
const singToken = (user)=>
    jwt.sign({id:user.id, role: user.role}, config.jwt.secret, {expiresIn: config.jwt.expiresIn})

module.exports={
    async register({name, email, password}){
        const user=await userService.create({name, email, password, role: 'user'});
        return {user, token: singToken(user)}
    },
async login({email, password}){
    if(!email || !password) throw new Apperror('Email és jelszó kötelező', 400);
    const user = await userRepository.findByEmailWithPassword(email);
    if(!user || !await becrypt.compare(password, user.password)){
        throw new Apperror('Hibás e-mail vagy jelszó! ', 400);
    }
    const {password: _, ...safeUser} = user.toJSON
    return{user: safeUser, token: singToken(user)};
},
verifyToken(token){
    try{
        return jwt.verify(token, config.jwt.secret);
    }
    catch{
        throw new Apperror('Érvénytelen vagy lejárt token!', 401);
    }
}

}