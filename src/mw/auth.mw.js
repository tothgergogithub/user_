const authService = require('../services/auth.services');
const AppError = require('../utils/AppError');
function authenticate(req,res,next){
    const [type, token] = (req.header.authorization || '' ).split(' ');
    if(type!=='Bearer' || !token) throw new AppError ('Bejelentkezés szükséges!', 401);
    try{
        req.user=authService.verifyToken(token);
    }catch (error){
        next(error);
    }
}