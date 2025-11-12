// server.js - SSL Certificate Management API with COMPLETELY FIXED SSL.com Integration
import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import Stripe from 'stripe';
import axios from 'axios';
import forge from 'node-forge';
import dotenv from 'dotenv';
import cors from 'cors';

dotenv.config();

const app = express();
app.use(express.json());

// Connect to MongoDB
const connectDB = async () => {
  try {
    await mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/ssl_certificate_app');
    console.log('✅ MongoDB Connected');
  } catch (error) {
    console.error('❌ Database connection error:', error);
    process.exit(1);
  }
};

app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// Stripe setup with toggle
const USE_STRIPE = process.env.USE_STRIPE === 'true';
let stripe = null;

if (USE_STRIPE) {
  stripe = new Stripe(process.env.STRIPE_SECRET_KEY, {
    apiVersion: '2023-10-16',
  });
  console.log('✅ Stripe integration ENABLED');
} else {
  console.log('✅ Stripe integration DISABLED - Using mock payments');
}

// SSL.com API Configuration
const SSL_CONFIG = {
  accountKey: process.env.SSL_ACCOUNT_KEY,
  secretKey: process.env.SSL_SECRET_KEY,
  baseURL: process.env.SSL_BASE_URL || 'https://sws-test.sslpki.com'
};

// Plan configurations
const PLANS = {
  FREE: {
    name: 'free',
    price: 0,
    certificateLimits: {
      basic: 1,
      san: 0,
      wildcard: 0
    },
    maxDuration: 365,
    minDuration: 365,
    maxServers: 1,
    validationMethods: ['email', 'http', 'dns'],
    supportsSAN: false,
    supportsWildcard: false,
    supportsRenewal: false
  },
  STANDARD: {
    name: 'standard', 
    price: 1000,
    certificateLimits: {
      basic: 3,
      san: 1,
      wildcard: 0
    },
    maxDuration: 365,
    minDuration: 365,
    maxServers: 3,
    validationMethods: ['email', 'http', 'dns'],
    supportsSAN: true,
    supportsWildcard: false,
    supportsRenewal: true
  },
  PREMIUM: {
    name: 'premium',
    price: 10000,
    certificateLimits: {
      basic: 5,
      san: 1,
      wildcard: 1
    },
    maxDuration: 765,
    minDuration: 365,
    maxServers: 999,
    validationMethods: ['email', 'dns'],
    supportsSAN: true,
    supportsWildcard: true,
    supportsRenewal: true
  }
};

// SSL.com Product IDs
const SSL_PRODUCTS = {
  BASIC: '106',
  SAN: '101',  
  WILDCARD: '105'
};

// User Schema
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true, select: false },
  role: { type: String, default: 'user' }
}, { timestamps: true });

userSchema.pre('save', async function(next) {
  if (!this.isModified('password')) next();
  const salt = await bcrypt.genSalt(10);
  this.password = await bcrypt.hash(this.password, salt);
});

userSchema.methods.getSignedJwtToken = function() {
  return jwt.sign({ id: this._id }, process.env.JWT_SECRET || 'secret', {
    expiresIn: process.env.JWT_EXPIRE || '30d',
  });
};

userSchema.methods.matchPassword = async function(enteredPassword) {
  return await bcrypt.compare(enteredPassword, this.password);
};

const User = mongoose.model('User', userSchema);

// Plan Schema
const planSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.ObjectId, ref: 'User', required: true },
  planType: { type: String, required: true },
  purchaseDate: { type: Date, default: Date.now },
  expiryDate: { type: Date, required: true },
  status: { type: String, default: 'active' },
  activeCertificates: {
    basic: { type: Number, default: 0 },
    san: { type: Number, default: 0 },
    wildcard: { type: Number, default: 0 }
  },
  issuedCertificates: {
    basic: { type: Number, default: 0 },
    san: { type: Number, default: 0 },
    wildcard: { type: Number, default: 0 }
  }
}, { timestamps: true });

const Plan = mongoose.model('Plan', planSchema);

// Certificate Order Schema
const certificateOrderSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.ObjectId, ref: 'User', required: true },
  plan: { type: mongoose.Schema.ObjectId, ref: 'Plan', required: true },
  domain: { type: String, required: true },
  sanDomains: [{ type: String }],
  isWildcard: { type: Boolean, default: false },
  certificateType: { type: String, enum: ['basic', 'san', 'wildcard'], default: 'basic' },
  csr: { type: String, required: true },
  privateKey: { type: String, required: true },
  orderId: { type: String },
  sslOrderRef: { type: String },
  validationMethod: { type: String, default: 'email' },
  selectedEmail: { type: String },
  validityPeriod: { type: Number },
  serverSoftware: { type: Number },
  status: { 
    type: String, 
    enum: ['draft', 'pending_validation', 'validating', 'issued', 'failed', 'cancelled'],
    default: 'draft'
  },
  validationInfo: { type: Object },
  certificateData: { type: Object },
  issuedDate: { type: Date },
  expiresAt: { type: Date },
  sslResponse: { type: Object },
  dcvDetails: { type: Object },
  productId: { type: String }
}, { timestamps: true });

const CertificateOrder = mongoose.model('CertificateOrder', certificateOrderSchema);

// Payment Schema
const paymentSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.ObjectId, ref: 'User', required: true },
  plan: { type: mongoose.Schema.ObjectId, ref: 'Plan', required: true },
  stripePaymentIntentId: { type: String },
  amount: { type: Number, required: true },
  currency: { type: String, default: 'usd' },
  status: { type: String, default: 'succeeded' },
  paymentMethod: { type: String },
  paymentDetails: { type: Object }
}, { timestamps: true });

const Payment = mongoose.model('Payment', paymentSchema);

// Auth Middleware
const protect = async (req, res, next) => {
  try {
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
      token = req.headers.authorization.split(' ')[1];
    }
    if (!token) {
      return res.status(401).json({ success: false, error: 'Please login' });
    }
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'secret');
    req.user = await User.findById(decoded.id);
    next();
  } catch (error) {
    res.status(401).json({ success: false, error: 'Invalid token' });
  }
};

// FIXED: Cancel certificate order with SSL.com - CORRECT ENDPOINT
const cancelSSLOrder = async (sslOrderRef) => {
  try {
    console.log('🗑️ Cancelling SSL.com order:', sslOrderRef);
    
    const response = await axios.delete(`${SSL_CONFIG.baseURL}/certificate/${sslOrderRef}`, {
      data: {
        account_key: SSL_CONFIG.accountKey,
        secret_key: SSL_CONFIG.secretKey,
        reason: 'cancelled'
      },
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 30000
    });

    console.log('✅ SSL.com cancellation successful');
    return { success: true, data: response.data };
  } catch (error) {
    console.error('❌ SSL.com cancellation error:');
    
    if (error.response) {
      console.error('Status:', error.response.status);
      console.error('Data:', error.response.data);
      
      // If order not found, it might already be cancelled
      if (error.response.status === 404) {
        return { 
          success: true, 
          data: { message: 'Order not found - may already be cancelled' } 
        };
      }
      
      return { 
        success: false, 
        error: error.response.data || `SSL.com cancellation failed: ${error.response.status}`
      };
    } else {
      console.error('Request setup error:', error.message);
      return { 
        success: false, 
        error: `Cancellation request failed: ${error.message}`
      };
    }
  }
};

// COMPLETELY FIXED: Check SSL.com order status - CORRECT ENDPOINT
const checkSSLOrderStatus = async (sslOrderRef) => {
  try {
    console.log('🔍 Checking SSL.com order status:', sslOrderRef);
    
    // FIXED: Use the correct endpoint /certificate/{ref} instead of /certificates
    const response = await axios.get(`${SSL_CONFIG.baseURL}/certificate/${sslOrderRef}`, {
      params: {
        account_key: SSL_CONFIG.accountKey,
        secret_key: SSL_CONFIG.secretKey
      },
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 30000
    });

    console.log('✅ SSL.com status check successful - Order found');
    return { success: true, data: response.data };
  } catch (error) {
    console.error('❌ SSL.com status check error:');
    
    if (error.response) {
      console.error('Status:', error.response.status);
      console.error('Data:', error.response.data);
      
      // If order not found, return appropriate status
      if (error.response.status === 404) {
        return { 
          success: true, 
          data: { 
            ref: sslOrderRef, 
            order_status: 'not_found',
            error: 'Order not found in SSL.com system'
          } 
        };
      }
      
      return { 
        success: false, 
        error: error.response.data || `SSL.com status check failed: ${error.response.status}`
      };
    } else if (error.request) {
      console.error('No response received:', error.request);
      return { 
        success: false, 
        error: 'No response from SSL.com API'
      };
    } else {
      console.error('Request setup error:', error.message);
      return { 
        success: false, 
        error: `Status check request failed: ${error.message}`
      };
    }
  }
};

// Generate CSR function
const generateCSR = (domain, sanDomains = [], isWildcard = false, organization = "My Company LLC", country = "US", state = "Texas", city = "Houston") => {
  try {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = keys.publicKey;
    
    const commonName = isWildcard ? domain.replace('*.', '') : domain;
    
    csr.setSubject([
      { name: "commonName", value: commonName },
      { name: "organizationName", value: organization },
      { name: "countryName", value: country },
      { shortName: "ST", value: state },
      { name: "localityName", value: city },
      { shortName: "OU", value: "IT Department" }
    ]);

    const allDomains = [domain, ...sanDomains];
    
    if (allDomains.length > 1 || isWildcard) {
      const altNames = allDomains.map(domainName => {
        if (domainName.startsWith('*.')) {
          return { type: 2, value: domainName };
        } else {
          return { type: 2, value: domainName };
        }
      });
      
      csr.setAttributes([{
        name: 'extensionRequest',
        extensions: [{
          name: 'subjectAltName',
          altNames: altNames
        }]
      }]);
    }

    csr.sign(keys.privateKey);
    const pemCsr = forge.pki.certificationRequestToPem(csr);
    const privateKeyPem = forge.pki.privateKeyToPem(keys.privateKey);
    
    return { csr: pemCsr, privateKey: privateKeyPem };
  } catch (error) {
    throw new Error(`CSR generation failed: ${error.message}`);
  }
};

// Mock payment collection
const collectPaymentDetails = async (planType, paymentDetails) => {
  console.log(`💳 Processing mock payment for ${planType} plan`);
  
  if (planType === 'free') {
    return {
      success: true,
      paymentId: 'free_plan_' + Date.now(),
      status: 'succeeded'
    };
  }

  if (!paymentDetails) {
    throw new Error('Payment details are required for paid plans');
  }

  const requiredFields = ['cardNumber', 'expiryMonth', 'expiryYear', 'cvc', 'cardholderName'];
  for (const field of requiredFields) {
    if (!paymentDetails[field]) {
      throw new Error(`Missing required payment field: ${field}`);
    }
  }

  await new Promise(resolve => setTimeout(resolve, 1000));
  
  return {
    success: true,
    paymentId: 'mock_pay_' + Date.now(),
    status: 'succeeded',
    transactionId: 'txn_' + Math.random().toString(36).substr(2, 9)
  };
};

// Determine SSL product ID based on certificate type
const getSSLProductId = (certificateType) => {
  switch (certificateType) {
    case 'wildcard':
      return SSL_PRODUCTS.WILDCARD;
    case 'san':
      return SSL_PRODUCTS.SAN;
    case 'basic':
    default:
      return SSL_PRODUCTS.BASIC;
  }
};

// Format DCV value based on validation method
const formatDCVValue = (validationMethod, domain) => {
  switch (validationMethod) {
    case 'email':
      return `admin@${domain.replace('*.', '')}`;
    case 'http':
      return 'http_csr_hash';
    case 'dns':
      return 'cname_csr_hash';
    default:
      return `admin@${domain.replace('*.', '')}`;
  }
};

// Submit to SSL.com API
const submitToSSLCom = async (certificateOrder, planConfig) => {
  try {
    const productId = getSSLProductId(certificateOrder.certificateType);

    const requestBody = {
      account_key: SSL_CONFIG.accountKey,
      secret_key: SSL_CONFIG.secretKey,
      product: productId,
      period: certificateOrder.validityPeriod.toString(),
      server_software: certificateOrder.serverSoftware.toString(),
      csr: certificateOrder.csr
    };

    const domains = {};
    
    if (certificateOrder.certificateType === 'wildcard') {
      const baseDomain = certificateOrder.domain.replace('*.', '');
      const wildcardDCV = formatDCVValue(certificateOrder.validationMethod, baseDomain);
      
      domains[`*.${baseDomain}`] = { dcv: wildcardDCV };
      domains[baseDomain] = { dcv: wildcardDCV };
      
    } else if (certificateOrder.certificateType === 'san') {
      const mainDomainDCV = formatDCVValue(certificateOrder.validationMethod, certificateOrder.domain);
      domains[certificateOrder.domain] = { dcv: mainDomainDCV };

      if (certificateOrder.sanDomains && certificateOrder.sanDomains.length > 0) {
        certificateOrder.sanDomains.forEach(domain => {
          const sanDCV = formatDCVValue(certificateOrder.validationMethod, domain);
          domains[domain] = { dcv: sanDCV };
        });
      }
      
    } else {
      const mainDomainDCV = formatDCVValue(certificateOrder.validationMethod, certificateOrder.domain);
      domains[certificateOrder.domain] = { dcv: mainDomainDCV };
    }

    requestBody.domains = domains;

    console.log('📤 Submitting to SSL.com API:', {
      url: `${SSL_CONFIG.baseURL}/certificates`,
      productId: productId,
      certificateType: certificateOrder.certificateType,
      domain: certificateOrder.domain,
      domains: Object.keys(domains),
      validationMethod: certificateOrder.validationMethod
    });

    const response = await axios.post(`${SSL_CONFIG.baseURL}/certificates`, requestBody, {
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 30000
    });

    console.log('✅ SSL.com API Response:', response.data);
    return { success: true, data: response.data, productId: productId };
  } catch (error) {
    console.error('❌ SSL.com API Error:');
    
    if (error.response) {
      console.error('Status:', error.response.status);
      console.error('Data:', error.response.data);
      
      return { 
        success: false, 
        error: error.response.data || `SSL.com API Error: ${error.response.status}`
      };
    } else if (error.request) {
      console.error('No response received:', error.request);
      return { 
        success: false, 
        error: 'No response from SSL.com API'
      };
    } else {
      console.error('Request setup error:', error.message);
      return { 
        success: false, 
        error: `Request failed: ${error.message}`
      };
    }
  }
};

// Health check API
app.get('/api/v1/health', (req, res) => {
  res.json({ 
    success: true, 
    message: 'SSL Certificate API is running', 
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV || 'development',
    stripeEnabled: USE_STRIPE,
    sslApiConfigured: !!SSL_CONFIG.accountKey
  });
});

// Register user
app.post('/api/v1/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ success: false, error: 'User already exists' });
    }
    const user = await User.create({ name, email, password });
    const token = user.getSignedJwtToken();
    res.status(201).json({
      success: true,
      token,
      user: { id: user._id, name: user.name, email: user.email, role: user.role }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Login user
app.post('/api/v1/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ success: false, error: 'Please provide email and password' });
    }
    const user = await User.findOne({ email }).select('+password');
    if (!user || !(await user.matchPassword(password))) {
      return res.status(401).json({ success: false, error: 'Invalid credentials' });
    }
    const token = user.getSignedJwtToken();
    res.json({
      success: true,
      token,
      user: { id: user._id, name: user.name, email: user.email, role: user.role }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get available plans
app.get('/api/v1/plans', protect, async (req, res) => {
  try {
    const formattedPlans = Object.keys(PLANS).reduce((acc, key) => {
      const plan = PLANS[key];
      acc[key.toLowerCase()] = {
        ...plan,
        displayPrice: plan.price === 0 ? 'Free' : `$${(plan.price / 100).toFixed(2)}`,
        priceInDollars: plan.price / 100,
        requiresPayment: plan.price > 0,
        stripeEnabled: USE_STRIPE
      };
      return acc;
    }, {});

    res.json({ 
      success: true, 
      data: { plans: formattedPlans },
      stripeEnabled: USE_STRIPE 
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Purchase plan
app.post('/api/v1/plans/purchase', protect, async (req, res) => {
  try {
    const { planType, paymentDetails } = req.body;
    const userId = req.user.id;

    if (!PLANS[planType.toUpperCase()]) {
      return res.status(400).json({ success: false, error: 'Invalid plan type' });
    }

    const planConfig = PLANS[planType.toUpperCase()];
    
    const existingPlan = await Plan.findOne({ 
      user: userId, 
      status: 'active',
      expiryDate: { $gt: new Date() }
    });
    
    if (existingPlan) {
      return res.status(400).json({ 
        success: false, 
        error: 'You already have an active plan. Please wait for it to expire or cancel it first.' 
      });
    }

    if (planConfig.price > 0) {
      if (USE_STRIPE) {
        if (!paymentDetails) {
          return res.status(400).json({ 
            success: false, 
            error: 'Payment details are required for paid plans with Stripe enabled' 
          });
        }
        
        const requiredFields = ['cardNumber', 'expiryMonth', 'expiryYear', 'cvc', 'cardholderName'];
        for (const field of requiredFields) {
          if (!paymentDetails[field]) {
            return res.status(400).json({ 
              success: false, 
              error: `Missing required payment field: ${field}` 
            });
          }
        }
      } else {
        if (!paymentDetails) {
          return res.status(400).json({ 
            success: false, 
            error: 'Payment details are required for paid plans' 
          });
        }
      }
    }

    let paymentData = null;

    if (planConfig.price > 0) {
      if (USE_STRIPE) {
        try {
          const paymentIntent = await stripe.paymentIntents.create({
            amount: planConfig.price,
            currency: 'usd',
            payment_method_types: ['card'],
            metadata: { 
              userId: userId.toString(), 
              planType: planType 
            }
          });

          paymentData = {
            clientSecret: paymentIntent.client_secret,
            paymentId: paymentIntent.id,
            amount: planConfig.price / 100,
            requiresPayment: true,
            method: 'stripe_payment'
          };
        } catch (stripeError) {
          console.error('Stripe error:', stripeError);
          return res.status(400).json({ 
            success: false, 
            error: `Payment processing failed: ${stripeError.message}` 
          });
        }
      } else {
        const paymentResult = await collectPaymentDetails(planType, paymentDetails);
        
        paymentData = {
          clientSecret: null,
          paymentId: paymentResult.paymentId,
          amount: planConfig.price / 100,
          requiresPayment: true,
          method: 'mock_payment',
          status: paymentResult.status,
          transactionId: paymentResult.transactionId
        };
      }
    } else {
      const paymentResult = await collectPaymentDetails(planType);
      
      paymentData = {
        clientSecret: null,
        paymentId: paymentResult.paymentId,
        amount: 0,
        requiresPayment: false,
        method: 'free_plan',
        status: paymentResult.status
      };
    }

    const expiryDate = new Date();
    expiryDate.setFullYear(expiryDate.getFullYear() + 1);

    const plan = await Plan.create({
      user: userId,
      planType: planType,
      expiryDate: expiryDate,
      activeCertificates: {
        basic: 0,
        san: 0,
        wildcard: 0
      },
      issuedCertificates: {
        basic: 0,
        san: 0,
        wildcard: 0
      }
    });

    await Payment.create({
      user: userId,
      plan: plan._id,
      stripePaymentIntentId: paymentData.paymentId,
      amount: planConfig.price,
      status: paymentData.status,
      paymentMethod: paymentData.method,
      paymentDetails: planConfig.price > 0 ? {
        cardLastFour: paymentDetails?.cardNumber?.slice(-4),
        cardType: 'visa',
        expiryMonth: paymentDetails?.expiryMonth,
        expiryYear: paymentDetails?.expiryYear
      } : undefined
    });

    res.status(201).json({
      success: true,
      message: `Plan purchased successfully`,
      data: {
        planId: plan._id,
        planType: planType,
        certificateLimits: planConfig.certificateLimits,
        expiryDate: expiryDate,
        payment: paymentData,
        stripeEnabled: USE_STRIPE
      }
    });
  } catch (error) {
    console.error('Plan purchase error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get user's current plan
app.get('/api/v1/plans/my-plan', protect, async (req, res) => {
  try {
    const userId = req.user.id;
    
    const plan = await Plan.findOne({ 
      user: userId, 
      status: 'active',
      expiryDate: { $gt: new Date() }
    });
    
    if (!plan) {
      return res.status(404).json({ 
        success: false, 
        error: 'No active plan found' 
      });
    }

    const planConfig = PLANS[plan.planType.toUpperCase()];
    
    // FIXED: Count certificates by type for this plan - EXCLUDING DRAFTS and CANCELLED
    const basicCount = await CertificateOrder.countDocuments({ 
      plan: plan._id,
      certificateType: 'basic',
      status: { $in: ['issued', 'pending_validation', 'validating'] }
    });
    
    const sanCount = await CertificateOrder.countDocuments({ 
      plan: plan._id,
      certificateType: 'san',
      status: { $in: ['issued', 'pending_validation', 'validating'] }
    });
    
    const wildcardCount = await CertificateOrder.countDocuments({ 
      plan: plan._id,
      certificateType: 'wildcard',
      status: { $in: ['issued', 'pending_validation', 'validating'] }
    });

    res.json({
      success: true,
      data: {
        plan: {
          id: plan._id,
          type: plan.planType,
          purchaseDate: plan.purchaseDate,
          expiryDate: plan.expiryDate,
          status: plan.status,
          limits: planConfig.certificateLimits,
          usage: {
            basic: {
              used: basicCount,
              limit: planConfig.certificateLimits.basic,
              remaining: Math.max(0, planConfig.certificateLimits.basic - basicCount)
            },
            san: {
              used: sanCount,
              limit: planConfig.certificateLimits.san,
              remaining: Math.max(0, planConfig.certificateLimits.san - sanCount)
            },
            wildcard: {
              used: wildcardCount,
              limit: planConfig.certificateLimits.wildcard,
              remaining: Math.max(0, planConfig.certificateLimits.wildcard - wildcardCount)
            }
          },
          features: {
            maxDuration: planConfig.maxDuration,
            minDuration: planConfig.minDuration,
            maxServers: planConfig.maxServers,
            validationMethods: planConfig.validationMethods,
            supportsSAN: planConfig.supportsSAN,
            supportsWildcard: planConfig.supportsWildcard,
            supportsRenewal: planConfig.supportsRenewal
          }
        }
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Generate CSR and create certificate order (DRAFT - doesn't count against limits)
app.post('/api/v1/certificates/generate', protect, async (req, res) => {
  try {
    const { planId, domain, sanDomains = [], isWildcard = false, certificateType = 'basic', organization, country, state, city } = req.body;
    const userId = req.user.id;

    if (!domain) {
      return res.status(400).json({ success: false, error: 'Domain is required' });
    }

    const userPlan = await Plan.findOne({ _id: planId, user: userId, status: 'active' });
    if (!userPlan) {
      return res.status(400).json({ success: false, error: 'Plan not found or inactive' });
    }

    const planConfig = PLANS[userPlan.planType.toUpperCase()];

    let actualCertificateType = certificateType;
    if (isWildcard) {
      actualCertificateType = 'wildcard';
    } else if (sanDomains && sanDomains.length > 0) {
      actualCertificateType = 'san';
    }

    if (actualCertificateType === 'san' && !planConfig.supportsSAN) {
      return res.status(400).json({ 
        success: false, 
        error: 'SAN certificates not supported in this plan' 
      });
    }

    if (actualCertificateType === 'wildcard' && !planConfig.supportsWildcard) {
      return res.status(400).json({ 
        success: false, 
        error: 'Wildcard certificates not supported in this plan' 
      });
    }

    if (actualCertificateType === 'san' && sanDomains.length > 0) {
      if (sanDomains.length > 0 && !planConfig.supportsSAN) {
        return res.status(400).json({ 
          success: false, 
          error: 'SAN domains not supported in this plan' 
        });
      }
    }

    // Generate CSR
    const { csr, privateKey } = generateCSR(domain, sanDomains, isWildcard, organization, country, state, city);

    // Create certificate order as draft (doesn't count against limits)
    const certificateOrder = await CertificateOrder.create({
      user: userId,
      plan: userPlan._id,
      domain: domain,
      sanDomains: sanDomains,
      isWildcard: isWildcard,
      certificateType: actualCertificateType,
      csr: csr,
      privateKey: privateKey,
      status: 'draft'
    });

    res.status(201).json({
      success: true,
      message: 'CSR generated successfully - Order created as draft',
      data: {
        orderId: certificateOrder._id,
        domain: domain,
        sanDomains: sanDomains,
        isWildcard: isWildcard,
        certificateType: actualCertificateType,
        csr: csr,
        privateKey: privateKey,
        planType: userPlan.planType,
        status: 'draft',
        note: 'This is a draft order and does not count against your plan limits until submitted for validation'
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Submit certificate to SSL.com for validation
app.post('/api/v1/certificates/submit', protect, async (req, res) => {
  try {
    const { orderId, validationMethod = 'email', validityPeriod, serverSoftware = 15 } = req.body;
    const userId = req.user.id;

    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId })
      .populate('plan');
    
    if (!certificateOrder) {
      return res.status(404).json({ success: false, error: 'Certificate order not found' });
    }

    if (certificateOrder.status !== 'draft') {
      return res.status(400).json({ 
        success: false, 
        error: 'Certificate order already submitted or cannot be modified' 
      });
    }

    const planConfig = PLANS[certificateOrder.plan.planType.toUpperCase()];

    // Validate duration
    const finalValidityPeriod = validityPeriod || planConfig.maxDuration;
    if (finalValidityPeriod < planConfig.minDuration) {
      return res.status(400).json({ 
        success: false, 
        error: `Minimum ${planConfig.minDuration} days required for this plan` 
      });
    }
    if (finalValidityPeriod > planConfig.maxDuration) {
      return res.status(400).json({ 
        success: false, 
        error: `Maximum ${planConfig.maxDuration} days allowed` 
      });
    }

    // FIXED: Check plan limits (excluding drafts and cancelled) - PROPERLY IMPLEMENTED
    const limits = planConfig.certificateLimits;
    const certificateType = certificateOrder.certificateType;
    
    const currentCount = await CertificateOrder.countDocuments({ 
      plan: certificateOrder.plan._id,
      certificateType: certificateType,
      status: { $in: ['issued', 'pending_validation', 'validating'] } // Only count active certificates
    });

    const limitForType = limits[certificateType];
    
    // FIXED: Proper limit check with clear error message
    if (currentCount >= limitForType) {
      return res.status(400).json({ 
        success: false, 
        error: `${certificateType.toUpperCase()} certificate limit reached (${currentCount}/${limitForType}). Please cancel an existing certificate or upgrade your plan.` 
      });
    }

    // Submit to SSL.com
    const sslResult = await submitToSSLCom({
      ...certificateOrder.toObject(),
      validationMethod,
      validityPeriod: finalValidityPeriod,
      serverSoftware
    }, planConfig);

    if (!sslResult.success) {
      return res.status(400).json({ 
        success: false, 
        error: `SSL.com submission failed: ${sslResult.error}` 
      });
    }

    const sslResponse = sslResult.data;

    // Prepare validation info
    let validationInfo = {};
    if (sslResponse.dcv_details && sslResponse.dcv_details.dcv_methods) {
      validationInfo = {
        method: validationMethod,
        dcvDetails: sslResponse.dcv_details,
        instructions: sslResponse.dcv_details.instructions,
        timestamp: new Date()
      };
    } else {
      if (validationMethod === 'email') {
        const selectedEmail = `admin@${certificateOrder.domain.replace('*.', '')}`;
        validationInfo = {
          method: 'email',
          emailSentTo: selectedEmail,
          message: `Verification email has been sent to ${selectedEmail}`,
          verificationSent: true,
          timestamp: new Date()
        };
      }
    }

    // Update certificate order status to pending_validation (now counts against limits)
    certificateOrder.validationMethod = validationMethod;
    certificateOrder.validityPeriod = finalValidityPeriod;
    certificateOrder.serverSoftware = serverSoftware;
    certificateOrder.selectedEmail = validationMethod === 'email' ? `admin@${certificateOrder.domain.replace('*.', '')}` : null;
    certificateOrder.validationInfo = validationInfo;
    certificateOrder.status = 'pending_validation';
    certificateOrder.sslOrderRef = sslResponse.ref;
    certificateOrder.sslResponse = sslResponse;
    certificateOrder.productId = sslResult.productId;
    certificateOrder.dcvDetails = sslResponse.dcv_details;
    certificateOrder.orderId = `ssl-${certificateOrder._id}`;
    
    await certificateOrder.save();

    // Update plan usage (increment active certificate count)
    const fieldToUpdate = `${certificateOrder.certificateType}`;
    await Plan.findByIdAndUpdate(certificateOrder.plan._id, {
      $inc: { [`activeCertificates.${fieldToUpdate}`]: 1 }
    });

    res.json({
      success: true,
      message: `Certificate submitted to SSL.com successfully`,
      data: {
        orderId: certificateOrder._id,
        sslOrderRef: sslResponse.ref,
        domain: certificateOrder.domain,
        certificateType: certificateOrder.certificateType,
        validityPeriod: finalValidityPeriod,
        validationMethod: validationMethod,
        validationInfo: validationInfo,
        dcvDetails: sslResponse.dcv_details,
        sslResponse: sslResponse,
        status: certificateOrder.status,
        productId: sslResult.productId
      }
    });
  } catch (error) {
    console.error('Submit certificate error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// Check SSL.com order status - COMPLETELY FIXED with correct endpoint
app.get('/api/v1/certificates/status/:orderId', protect, async (req, res) => {
  try {
    const { orderId } = req.params;
    const userId = req.user.id;

    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId });
    if (!certificateOrder || !certificateOrder.sslOrderRef) {
      return res.status(404).json({ success: false, error: 'Order not found or not submitted to SSL.com' });
    }

    // FIXED: Make REAL API call to SSL.com with CORRECT endpoint /certificate/{ref}
    const statusResult = await checkSSLOrderStatus(certificateOrder.sslOrderRef);
    
    if (!statusResult.success) {
      return res.status(400).json({ 
        success: false, 
        error: `Failed to check SSL.com status: ${statusResult.error}` 
      });
    }

    const sslData = statusResult.data;
    
    // Map SSL.com status to our internal status
    let newStatus = certificateOrder.status;
    let statusChanged = false;

    if (sslData && sslData.order_status) {
      const sslStatus = sslData.order_status.toLowerCase();
      
      if (sslStatus.includes('issued') || sslStatus === 'issued') {
        newStatus = 'issued';
        statusChanged = certificateOrder.status !== 'issued';
      } else if (sslStatus.includes('failed') || sslStatus.includes('error') || sslStatus === 'not_found') {
        newStatus = 'failed';
        statusChanged = certificateOrder.status !== 'failed';
      } else if (sslStatus.includes('validating') || sslStatus.includes('pending')) {
        newStatus = 'validating';
        statusChanged = certificateOrder.status !== 'validating';
      } else if (sslStatus.includes('cancelled')) {
        newStatus = 'cancelled';
        statusChanged = certificateOrder.status !== 'cancelled';
      }
    }

    // Update certificate order if status changed
    if (statusChanged) {
      certificateOrder.status = newStatus;
      certificateOrder.sslResponse = sslData;
      
      if (newStatus === 'issued') {
        certificateOrder.issuedDate = new Date();
        certificateOrder.expiresAt = new Date();
        certificateOrder.expiresAt.setDate(certificateOrder.expiresAt.getDate() + certificateOrder.validityPeriod);
        
        // Move from active to issued count
        await Plan.findByIdAndUpdate(certificateOrder.plan._id, {
          $inc: { 
            [`activeCertificates.${certificateOrder.certificateType}`]: -1,
            [`issuedCertificates.${certificateOrder.certificateType}`]: 1
          }
        });
      } else if (newStatus === 'failed' || newStatus === 'cancelled') {
        // If failed or cancelled, restore capacity
        if (certificateOrder.status !== 'draft') {
          await Plan.findByIdAndUpdate(certificateOrder.plan._id, {
            $inc: { [`activeCertificates.${certificateOrder.certificateType}`]: -1 }
          });
        }
      }
      
      await certificateOrder.save();
    }

    res.json({
      success: true,
      data: {
        orderId: certificateOrder._id,
        sslOrderRef: certificateOrder.sslOrderRef,
        domain: certificateOrder.domain,
        certificateType: certificateOrder.certificateType,
        status: certificateOrder.status,
        sslStatus: sslData.order_status,
        sslData: sslData,
        validationInfo: certificateOrder.validationInfo,
        dcvDetails: certificateOrder.dcvDetails,
        issuedDate: certificateOrder.issuedDate,
        expiresAt: certificateOrder.expiresAt,
        certificateData: certificateOrder.certificateData,
        statusChanged: statusChanged,
        lastChecked: new Date()
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Cancel certificate order - FIXED with correct endpoint
app.post('/api/v1/certificates/cancel/:orderId', protect, async (req, res) => {
  try {
    const { orderId } = req.params;
    const userId = req.user.id;

    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId });
    if (!certificateOrder) {
      return res.status(404).json({ success: false, error: 'Order not found' });
    }

    if (['issued', 'cancelled'].includes(certificateOrder.status)) {
      return res.status(400).json({ 
        success: false, 
        error: `Cannot cancel order with status: ${certificateOrder.status}` 
      });
    }

    let sslCancellationResult = null;

    // If order was submitted to SSL.com (has sslOrderRef), cancel it there too
    if (certificateOrder.sslOrderRef && certificateOrder.status !== 'draft') {
      sslCancellationResult = await cancelSSLOrder(certificateOrder.sslOrderRef);
      
      if (!sslCancellationResult.success) {
        return res.status(400).json({ 
          success: false, 
          error: `Failed to cancel order with SSL.com: ${sslCancellationResult.error}` 
        });
      }
    }

    // If order was submitted to SSL.com (not draft), decrement plan usage
    if (certificateOrder.status !== 'draft') {
      const fieldToUpdate = `${certificateOrder.certificateType}`;
      await Plan.findByIdAndUpdate(certificateOrder.plan._id, {
        $inc: { [`activeCertificates.${fieldToUpdate}`]: -1 }
      });
    }

    certificateOrder.status = 'cancelled';
    certificateOrder.sslResponse = {
      ...certificateOrder.sslResponse,
      cancellation: sslCancellationResult?.data || { cancelled_at: new Date() }
    };
    
    await certificateOrder.save();

    res.json({
      success: true,
      message: 'Certificate order cancelled successfully',
      data: {
        orderId: certificateOrder._id,
        status: certificateOrder.status,
        sslCancelled: !!sslCancellationResult,
        sslOrderRef: certificateOrder.sslOrderRef,
        note: certificateOrder.status !== 'draft' ? 
              'Plan capacity has been restored and order cancelled with SSL.com' : 
              'Draft order cancelled'
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get user certificates
app.get('/api/v1/certificates', protect, async (req, res) => {
  try {
    const userId = req.user.id;
    const { status, planId, certificateType } = req.query;
    
    let filter = { user: userId };
    if (status) filter.status = status;
    if (planId) filter.plan = planId;
    if (certificateType) filter.certificateType = certificateType;

    const certificates = await CertificateOrder.find(filter)
      .select('-privateKey')
      .populate('plan', 'planType')
      .sort({ createdAt: -1 });

    res.json({
      success: true,
      data: {
        certificates,
        totals: {
          all: certificates.length,
          draft: certificates.filter(c => c.status === 'draft').length,
          pending: certificates.filter(c => ['pending_validation', 'validating'].includes(c.status)).length,
          issued: certificates.filter(c => c.status === 'issued').length,
          failed: certificates.filter(c => c.status === 'failed').length,
          cancelled: certificates.filter(c => c.status === 'cancelled').length
        }
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Start server
const PORT = process.env.PORT || 3000;
connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`🚀 Server running on port ${PORT}`);
    console.log(`📋 Health check: http://localhost:${PORT}/api/v1/health`);
    console.log(`💳 Stripe mode: ${USE_STRIPE ? 'ENABLED' : 'DISABLED (Mock Payments)'}`);
    console.log(`🔐 SSL.com API: ${SSL_CONFIG.accountKey ? 'CONFIGURED' : 'NOT CONFIGURED'}`);
    console.log('✅ All models initialized:');
    console.log('   - User');
    console.log('   - Plan');
    console.log('   - CertificateOrder');
    console.log('   - Payment');
    console.log('🔐 Authentication endpoints:');
    console.log('   - POST /api/v1/auth/register');
    console.log('   - POST /api/v1/auth/login');
    console.log('📊 Plan endpoints:');
    console.log('   - GET  /api/v1/plans');
    console.log('   - POST /api/v1/plans/purchase');
    console.log('   - GET  /api/v1/plans/my-plan');
    console.log('📜 Certificate endpoints:');
    console.log('   - POST /api/v1/certificates/generate (Draft - no limit)');
    console.log('   - POST /api/v1/certificates/submit (Submit to SSL.com)');
    console.log('   - GET  /api/v1/certificates/status/:orderId');
    console.log('   - POST /api/v1/certificates/cancel/:orderId');
    console.log('   - GET  /api/v1/certificates');
    console.log('\n💰 Available Plans:');
    console.log('   FREE: 1 Basic SSL (365 days) - $0');
    console.log('   STANDARD: 3 Basic + 1 SAN SSL (365+ days) - $10');
    console.log('   PREMIUM: 5 Basic + 1 SAN + 1 Wildcard SSL (365+ days) - $100');
  });
});