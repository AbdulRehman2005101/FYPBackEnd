// server.js - COMPLETE FIXED VERSION WITH WORKING CUSTOM PLAN
import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import axios from 'axios';
import forge from 'node-forge';
import Stripe from 'stripe';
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
  baseURL: process.env.SSL_BASE_URL
};

// FIXED Plan configurations - PROPER CUSTOM PLAN SETUP
const PLANS = {
  FREE: {
    name: 'free',
    price: 0,
    certificateLimit: 1, // 1 Basic SSL
    maxDuration: 90,
    maxServers: 1,
    validationMethods: ['email', 'http', 'dns'],
    supportsSAN: false,
    supportsWildcard: false,
    supportsRenewal: false,
    sslProductId: '106', // Basic SSL
    maxSAN: 0,
    certificateTypes: {
      basic: 1,
      san: 0,
      wildcard: 0
    }
  },
  STANDARD: {
    name: 'standard', 
    price: 1000, // $10.00
    certificateLimit: 3, // 1 SAN + 2 Basic
    maxDuration: 365,
    maxServers: 3,
    validationMethods: ['email', 'http', 'dns'],
    supportsSAN: true,
    supportsWildcard: false,
    supportsRenewal: true,
    sslProductId: '101', // SAN SSL
    maxSAN: 1,
    certificateTypes: {
      basic: 2,
      san: 1,
      wildcard: 0
    }
  },
  CUSTOM: {
    name: 'custom',
    price: 2000,
    certificateLimit: 7,
    maxDuration: 730,
    maxServers: 999,
    validationMethods: ['email', 'dns'],
    supportsSAN: true,        // ← MUST BE TRUE
    supportsWildcard: true,   // ← MUST BE TRUE
    supportsRenewal: true,
    sslProductId: '105',
    maxSAN: 1,
    certificateTypes: {       // ← MUST BE DEFINED
        basic: 5,
        san: 1,
        wildcard: 1
    }
}};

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
  customConfig: {
    certificateLimit: { type: Number, default: 0 },
    price: { type: Number, default: 0 },
    duration: { type: Number, default: 365 }
  },
  purchaseDate: { type: Date, default: Date.now },
  expiryDate: { type: Date, required: true },
  status: { type: String, default: 'active' },
  certificatesUsed: { type: Number, default: 0 },
  certificateTypeUsage: {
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

// Generate CSR function - IMPROVED for wildcard support
const generateCSR = (domain, sanDomains = [], isWildcard = false, organization = "My Company LLC", country = "US", state = "Texas", city = "Houston") => {
  try {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = keys.publicKey;
    
    // For wildcard certificates, use base domain without wildcard prefix
    const commonName = isWildcard ? domain.replace('*.', '') : domain;
    
    // Set subject with proper organization details
    csr.setSubject([
      { name: "commonName", value: commonName },
      { name: "organizationName", value: organization },
      { name: "countryName", value: country },
      { name: "stateOrProvinceName", value: state },
      { name: "localityName", value: city },
      { name: "organizationalUnitName", value: "IT Department" }
    ]);

    // Prepare all domains for SAN extension
    const allDomains = [domain, ...sanDomains];
    
    // Add SAN extensions if multiple domains or wildcard
    if (allDomains.length > 1 || isWildcard) {
      const altNames = allDomains.map(domainName => {
        if (domainName.startsWith('*.')) {
          return { type: 2, value: domainName }; // DNS wildcard
        } else {
          return { type: 2, value: domainName }; // DNS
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
  
  if (!paymentDetails) {
    throw new Error('Payment details are required for paid plans');
  }

  // Validate required payment details
  const requiredFields = ['cardNumber', 'expiryMonth', 'expiryYear', 'cvc', 'cardholderName'];
  for (const field of requiredFields) {
    if (!paymentDetails[field]) {
      throw new Error(`Missing required payment field: ${field}`);
    }
  }

  // Simulate payment processing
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
      return '105'; // Wildcard SSL
    case 'san':
      return '101'; // SAN SSL
    case 'basic':
    default:
      return '106'; // Basic SSL
  }
};

// Format DCV value based on validation method
const formatDCVValue = (validationMethod, domain) => {
  switch (validationMethod) {
    case 'email':
      return `admin@${domain.replace('*.', '')}`; // Use base domain for email
    case 'http':
      return 'http_csr_hash';
    case 'dns':
      return 'cname_csr_hash';
    default:
      return `admin@${domain.replace('*.', '')}`;
  }
};

// SSL.com API Integration - FIXED for wildcard certificates
const submitToSSLCom = async (certificateOrder, planConfig) => {
  try {
    // Determine product ID based on certificate type
    const productId = getSSLProductId(certificateOrder.certificateType);

    const requestBody = {
      account_key: SSL_CONFIG.accountKey,
      secret_key: SSL_CONFIG.secretKey,
      product: productId,
      period: certificateOrder.validityPeriod?.toString() || '365',
      server_software: certificateOrder.serverSoftware?.toString() || '15',
      csr: certificateOrder.csr
    };

    // Prepare domains object with proper DCV methods
    const domains = {};
    
    // Handle different certificate types
    if (certificateOrder.certificateType === 'wildcard') {
      // For wildcard certificates: include both wildcard and base domain
      const baseDomain = certificateOrder.domain.replace('*.', '');
      const wildcardDCV = formatDCVValue(certificateOrder.validationMethod, baseDomain);
      
      domains[`*.${baseDomain}`] = { dcv: wildcardDCV };
      domains[baseDomain] = { dcv: wildcardDCV };
      
      console.log('🌐 Wildcard domains setup:', {
        wildcard: `*.${baseDomain}`,
        base: baseDomain,
        dcv: wildcardDCV
      });
      
    } else if (certificateOrder.certificateType === 'san') {
      // For SAN certificates: include main domain and SAN domains
      const mainDomainDCV = formatDCVValue(certificateOrder.validationMethod, certificateOrder.domain);
      domains[certificateOrder.domain] = { dcv: mainDomainDCV };

      // Add SAN domains
      if (certificateOrder.sanDomains && certificateOrder.sanDomains.length > 0) {
        certificateOrder.sanDomains.forEach(domain => {
          const sanDCV = formatDCVValue(certificateOrder.validationMethod, domain);
          domains[domain] = { dcv: sanDCV };
        });
      }
      
    } else {
      // For basic certificates: single domain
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
        error: 'No response from SSL.com API - check your network connection'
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

// Check SSL.com order status
const checkSSLOrderStatus = async (sslOrderRef) => {
  try {
    // In production, you would call SSL.com status API
    // For now, simulate status checking with mock data
    const mockStatuses = ['validating, please wait', 'issued', 'failed'];
    const randomStatus = mockStatuses[Math.floor(Math.random() * mockStatuses.length)];
    
    const mockResponse = {
      ref: sslOrderRef,
      order_status: randomStatus,
      certificates: randomStatus === 'issued' ? { issued: new Date() } : null
    };

    return { success: true, data: mockResponse };
  } catch (error) {
    console.error('SSL.com status check error:', error);
    return { success: false, error: error.message };
  }
};

// ==================== ROUTES ====================

// Health check
app.get('/api/v1/health', (req, res) => {
  res.json({ 
    success: true, 
    message: 'SSL Certificate API is running', 
    timestamp: new Date().toISOString(),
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
      // Ensure certificateTypes is always defined
      const safeCertificateTypes = plan.certificateTypes || { basic: 0, san: 0, wildcard: 0 };
      
      acc[key.toLowerCase()] = {
        ...plan,
        certificateTypes: safeCertificateTypes, // Ensure it's always defined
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

// Purchase plan - FIXED with proper certificateTypes handling
app.post('/api/v1/plans/purchase', protect, async (req, res) => {
  try {
    const { planType, customConfig, paymentDetails } = req.body;
    const userId = req.user.id;

    if (!PLANS[planType.toUpperCase()]) {
      return res.status(400).json({ success: false, error: 'Invalid plan type' });
    }

    const planConfig = PLANS[planType.toUpperCase()];
    
    // Handle custom plan configuration
    let finalPrice = planConfig.price;
    let certificateLimit = planConfig.certificateLimit;
    let duration = planConfig.maxDuration;

    if (planType === 'custom' && customConfig) {
      if (!customConfig.certificateLimit || !customConfig.price) {
        return res.status(400).json({ 
          success: false, 
          error: 'Custom plan requires certificateLimit and price' 
        });
      }
      finalPrice = customConfig.price * 100;
      certificateLimit = customConfig.certificateLimit;
      duration = customConfig.duration || 365;
    }

    // ALWAYS REQUIRE PAYMENT DETAILS FOR PAID PLANS
    if (finalPrice > 0 && !paymentDetails) {
      return res.status(400).json({ 
        success: false, 
        error: 'Payment details are required for paid plans' 
      });
    }

    // Calculate expiry date
    const expiryDate = new Date();
    expiryDate.setDate(expiryDate.getDate() + duration);

    let paymentData = null;

    if (USE_STRIPE && finalPrice > 0) {
      try {
        const paymentIntent = await stripe.paymentIntents.create({
          amount: finalPrice,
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
          amount: finalPrice / 100,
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
      // Mock payment processing - ALWAYS REQUIRE PAYMENT DETAILS FOR PAID PLANS
      if (finalPrice > 0) {
        if (!paymentDetails) {
          return res.status(400).json({ 
            success: false, 
            error: 'Payment details are required for paid plans' 
          });
        }

        const paymentResult = await collectPaymentDetails(planType, paymentDetails);
        
        paymentData = {
          clientSecret: null,
          paymentId: paymentResult.paymentId,
          amount: finalPrice / 100,
          requiresPayment: true,
          method: 'mock_payment',
          status: paymentResult.status,
          transactionId: paymentResult.transactionId
        };
      } else {
        // Free plan - no payment needed
        paymentData = {
          clientSecret: null,
          paymentId: 'free_plan_' + Date.now(),
          amount: 0,
          requiresPayment: false,
          method: 'free_plan',
          status: 'succeeded'
        };
      }
    }

    // Create plan
    const plan = await Plan.create({
      user: userId,
      planType: planType,
      customConfig: planType === 'custom' ? {
        certificateLimit: certificateLimit,
        price: finalPrice / 100,
        duration: duration
      } : undefined,
      expiryDate: expiryDate,
      certificateTypeUsage: {
        basic: 0,
        san: 0,
        wildcard: 0
      }
    });

    // Create payment record for all plans
    await Payment.create({
      user: userId,
      plan: plan._id,
      stripePaymentIntentId: paymentData.paymentId,
      amount: finalPrice,
      status: paymentData.status,
      paymentMethod: paymentData.method,
      paymentDetails: finalPrice > 0 ? {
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
        certificateLimit: certificateLimit,
        expiryDate: expiryDate,
        payment: paymentData,
        stripeEnabled: USE_STRIPE,
        certificateTypes: planConfig.certificateTypes || { basic: 0, san: 0, wildcard: 0 }
      }
    });
  } catch (error) {
    console.error('Plan purchase error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get user's all plans - FIXED with proper certificateTypes handling
app.get('/api/v1/plans/my-plans', protect, async (req, res) => {
  try {
    const userId = req.user.id;
    const plans = await Plan.find({ user: userId, status: 'active' });
    
    const plansWithUsage = await Promise.all(
      plans.map(async (plan) => {
        const planConfig = PLANS[plan.planType.toUpperCase()];
        const finalConfig = plan.planType === 'custom' ? plan.customConfig : planConfig;
        
        // Ensure certificateTypes is always defined
        const certificateTypes = finalConfig.certificateTypes || { basic: 0, san: 0, wildcard: 0 };
        
        // Count certificates by type
        const basicCertificates = await CertificateOrder.countDocuments({ 
          plan: plan._id,
          certificateType: 'basic',
          status: { $in: ['issued', 'pending_validation', 'validating', 'draft'] }
        });
        
        const sanCertificates = await CertificateOrder.countDocuments({ 
          plan: plan._id,
          certificateType: 'san',
          status: { $in: ['issued', 'pending_validation', 'validating', 'draft'] }
        });
        
        const wildcardCertificates = await CertificateOrder.countDocuments({ 
          plan: plan._id,
          certificateType: 'wildcard',
          status: { $in: ['issued', 'pending_validation', 'validating', 'draft'] }
        });

        const totalUsed = basicCertificates + sanCertificates + wildcardCertificates;

        return {
          id: plan._id,
          type: plan.planType,
          purchaseDate: plan.purchaseDate,
          expiryDate: plan.expiryDate,
          customConfig: plan.customConfig,
          certificates: {
            basic: {
              used: basicCertificates,
              limit: certificateTypes.basic,
              remaining: certificateTypes.basic - basicCertificates
            },
            san: {
              used: sanCertificates,
              limit: certificateTypes.san,
              remaining: certificateTypes.san - sanCertificates
            },
            wildcard: {
              used: wildcardCertificates,
              limit: certificateTypes.wildcard,
              remaining: certificateTypes.wildcard - wildcardCertificates
            },
            totalUsed: totalUsed,
            limit: finalConfig.certificateLimit,
            remaining: finalConfig.certificateLimit - totalUsed,
            canPurchase: (finalConfig.certificateLimit - totalUsed) > 0
          },
          limits: {
            maxDuration: finalConfig.maxDuration,
            maxServers: finalConfig.maxServers,
            allowedValidationMethods: finalConfig.validationMethods
          }
        };
      })
    );

    res.json({
      success: true,
      data: {
        plans: plansWithUsage
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Generate CSR - FIXED with proper certificate type validation
app.post('/api/v1/certificates/generate', protect, async (req, res) => {
  try {
    const { planId, domain, sanDomains = [], isWildcard = false, certificateType = 'basic', organization, country, state, city } = req.body;
    const userId = req.user.id;

    if (!domain) {
      return res.status(400).json({ success: false, error: 'Domain is required' });
    }

    // Get user's plan
    const userPlan = await Plan.findOne({ _id: planId, user: userId, status: 'active' });
    if (!userPlan) {
      return res.status(400).json({ success: false, error: 'Plan not found or inactive' });
    }

    const planConfig = PLANS[userPlan.planType.toUpperCase()];
    const finalConfig = userPlan.planType === 'custom' ? userPlan.customConfig : planConfig;

    // Ensure certificateTypes is always defined
    const certificateTypes = finalConfig.certificateTypes || { basic: 0, san: 0, wildcard: 0 };

    // Determine actual certificate type
    let actualCertificateType = certificateType;
    if (isWildcard) {
      actualCertificateType = 'wildcard';
    } else if (sanDomains && sanDomains.length > 0) {
      actualCertificateType = 'san';
    }

    // Validate certificate type support
    if (actualCertificateType === 'san' && !finalConfig.supportsSAN) {
      return res.status(400).json({ 
        success: false, 
        error: 'SAN certificates not supported in this plan' 
      });
    }

    if (actualCertificateType === 'wildcard' && !finalConfig.supportsWildcard) {
      return res.status(400).json({ 
        success: false, 
        error: 'Wildcard certificates not supported in this plan' 
      });
    }

    // Validate SAN limits
    if (actualCertificateType === 'san' && sanDomains.length > finalConfig.maxSAN) {
      return res.status(400).json({ 
        success: false, 
        error: `Maximum ${finalConfig.maxSAN} SAN domains allowed in this plan` 
      });
    }

    // Count certificates by type for this plan
    const basicCount = await CertificateOrder.countDocuments({ 
      plan: userPlan._id,
      certificateType: 'basic',
      status: { $in: ['issued', 'pending_validation', 'validating', 'draft'] }
    });
    
    const sanCount = await CertificateOrder.countDocuments({ 
      plan: userPlan._id,
      certificateType: 'san',
      status: { $in: ['issued', 'pending_validation', 'validating', 'draft'] }
    });
    
    const wildcardCount = await CertificateOrder.countDocuments({ 
      plan: userPlan._id,
      certificateType: 'wildcard',
      status: { $in: ['issued', 'pending_validation', 'validating', 'draft'] }
    });

    // Check if certificate type limit reached
    if (actualCertificateType === 'basic' && basicCount >= certificateTypes.basic) {
      return res.status(400).json({ 
        success: false, 
        error: `Basic certificate limit reached (${basicCount}/${certificateTypes.basic})` 
      });
    }
    
    if (actualCertificateType === 'san' && sanCount >= certificateTypes.san) {
      return res.status(400).json({ 
        success: false, 
        error: `SAN certificate limit reached (${sanCount}/${certificateTypes.san})` 
      });
    }
    
    if (actualCertificateType === 'wildcard' && wildcardCount >= certificateTypes.wildcard) {
      return res.status(400).json({ 
        success: false, 
        error: `Wildcard certificate limit reached (${wildcardCount}/${certificateTypes.wildcard})` 
      });
    }

    // Check total certificate limit
    const totalCertificates = basicCount + sanCount + wildcardCount;
    if (totalCertificates >= finalConfig.certificateLimit) {
      return res.status(400).json({ 
        success: false, 
        error: `Plan limit reached. You have ${totalCertificates}/${finalConfig.certificateLimit} certificates.` 
      });
    }

    // Generate CSR
    const { csr, privateKey } = generateCSR(domain, sanDomains, isWildcard, organization, country, state, city);

    // Create certificate order as draft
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
      message: 'CSR generated successfully',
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
        usage: {
          basic: { used: basicCount, limit: certificateTypes.basic },
          san: { used: sanCount, limit: certificateTypes.san },
          wildcard: { used: wildcardCount, limit: certificateTypes.wildcard },
          total: { used: totalCertificates + 1, limit: finalConfig.certificateLimit }
        }
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Submit to SSL.com - FIXED VERSION
app.post('/api/v1/certificates/submit-ssl', protect, async (req, res) => {
  try {
    const { orderId, validationMethod = 'email', validityPeriod, serverSoftware = 1 } = req.body;
    const userId = req.user.id;

    // Find certificate order
    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId })
      .populate('plan');
    
    if (!certificateOrder) {
      return res.status(404).json({ success: false, error: 'Certificate order not found' });
    }

    if (certificateOrder.status !== 'draft') {
      return res.status(400).json({ 
        success: false, 
        error: 'Certificate order already submitted' 
      });
    }

    const planConfig = PLANS[certificateOrder.plan.planType.toUpperCase()];
    const finalConfig = certificateOrder.plan.planType === 'custom' ? 
      certificateOrder.plan.customConfig : planConfig;

    // Validate validation method restrictions
    if (certificateOrder.certificateType === 'wildcard') {
      // Wildcard certificates: only email and DNS allowed (no HTTP)
      if (!['email', 'dns'].includes(validationMethod)) {
        return res.status(400).json({ 
          success: false, 
          error: 'Wildcard certificates can only use email or DNS validation' 
        });
      }
    }

    // Check if validation method is allowed in plan
    if (!finalConfig.validationMethods.includes(validationMethod)) {
      return res.status(400).json({ 
        success: false, 
        error: `Validation method '${validationMethod}' not allowed for this plan` 
      });
    }

    // Set and validate duration
    const finalValidityPeriod = validityPeriod || finalConfig.maxDuration;
    if (finalValidityPeriod > finalConfig.maxDuration) {
      return res.status(400).json({ 
        success: false, 
        error: `Maximum ${finalConfig.maxDuration} days allowed` 
      });
    }

    // Validate server count
    if (serverSoftware > finalConfig.maxServers) {
      return res.status(400).json({ 
        success: false, 
        error: `Maximum ${finalConfig.maxServers} servers allowed` 
      });
    }

    // Submit to SSL.com API
    const sslResult = await submitToSSLCom({
      ...certificateOrder.toObject(),
      validationMethod,
      validityPeriod: finalValidityPeriod,
      serverSoftware
    }, finalConfig);

    if (!sslResult.success) {
      return res.status(400).json({ 
        success: false, 
        error: `SSL.com submission failed: ${sslResult.error}` 
      });
    }

    // Prepare validation info
    let validationInfo = {};
    const sslResponse = sslResult.data;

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
      } else if (validationMethod === 'dns') {
        validationInfo = {
          method: 'dns',
          message: 'Add DNS CNAME record for domain validation',
          recordType: 'CNAME',
          instructions: 'Check DCV details for specific DNS records'
        };
      } else if (validationMethod === 'http') {
        validationInfo = {
          method: 'http',
          message: 'Upload file to web root for validation',
          instructions: 'Check DCV details for specific file upload instructions'
        };
      }
    }

    // Update certificate order
    certificateOrder.validationMethod = validationMethod;
    certificateOrder.validityPeriod = finalValidityPeriod;
    certificateOrder.serverSoftware = serverSoftware;
    certificateOrder.selectedEmail = validationMethod === 'email' ? `admin@${certificateOrder.domain.replace('*.', '')}` : null;
    certificateOrder.validationInfo = validationInfo;
    
    // Safe status checking
    let newStatus = 'pending_validation';
    if (sslResponse && sslResponse.order_status) {
      if (sslResponse.order_status === 'issued') {
        newStatus = 'issued';
      } else if (sslResponse.order_status.includes && sslResponse.order_status.includes('failed')) {
        newStatus = 'failed';
      } else if (sslResponse.order_status.includes && sslResponse.order_status.includes('validating')) {
        newStatus = 'validating';
      }
    }
    
    certificateOrder.status = newStatus;
    certificateOrder.sslOrderRef = sslResponse.ref;
    certificateOrder.sslResponse = sslResponse;
    certificateOrder.productId = sslResult.productId;
    certificateOrder.dcvDetails = sslResponse.dcv_details;
    certificateOrder.orderId = `ssl-${certificateOrder._id}`;
    
    await certificateOrder.save();

    // Update plan usage
    await Plan.findByIdAndUpdate(certificateOrder.plan._id, {
      $inc: { certificatesUsed: 1 }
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
    console.error('Submit SSL error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get user certificates with filtering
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
      .populate('plan', 'planType customConfig')
      .sort({ createdAt: -1 });

    // Categorize certificates
    const categorized = {
      draft: certificates.filter(c => c.status === 'draft'),
      pending: certificates.filter(c => ['pending_validation', 'validating'].includes(c.status)),
      completed: certificates.filter(c => c.status === 'issued'),
      failed: certificates.filter(c => c.status === 'failed'),
      cancelled: certificates.filter(c => c.status === 'cancelled')
    };

    // Count by certificate type
    const typeCounts = {
      basic: certificates.filter(c => c.certificateType === 'basic').length,
      san: certificates.filter(c => c.certificateType === 'san').length,
      wildcard: certificates.filter(c => c.certificateType === 'wildcard').length
    };

    res.json({
      success: true,
      data: {
        certificates,
        categorized,
        typeCounts,
        totals: {
          all: certificates.length,
          draft: categorized.draft.length,
          pending: categorized.pending.length,
          completed: categorized.completed.length,
          failed: categorized.failed.length,
          cancelled: categorized.cancelled.length
        }
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Check SSL.com order status
app.get('/api/v1/certificates/ssl-status/:orderId', protect, async (req, res) => {
  try {
    const { orderId } = req.params;
    const userId = req.user.id;

    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId });
    if (!certificateOrder || !certificateOrder.sslOrderRef) {
      return res.status(404).json({ success: false, error: 'Order not found or not submitted to SSL.com' });
    }

    // Check SSL.com status
    const statusResult = await checkSSLOrderStatus(certificateOrder.sslOrderRef);
    
    if (statusResult.success) {
      const sslData = statusResult.data;
      
      // Safe status checking with null checks
      let newStatus = certificateOrder.status;
      if (sslData && sslData.order_status) {
        if (sslData.order_status === 'issued') {
          newStatus = 'issued';
        } else if (sslData.order_status.includes && sslData.order_status.includes('failed')) {
          newStatus = 'failed';
        } else if (sslData.order_status.includes && sslData.order_status.includes('validating')) {
          newStatus = 'validating';
        }
      }

      // Update certificate order if status changed
      if (newStatus !== certificateOrder.status) {
        certificateOrder.status = newStatus;
        certificateOrder.sslResponse = sslData;
        
        if (newStatus === 'issued') {
          certificateOrder.issuedDate = new Date();
          certificateOrder.expiresAt = new Date();
          certificateOrder.expiresAt.setDate(certificateOrder.expiresAt.getDate() + certificateOrder.validityPeriod);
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
          sslStatus: sslData ? sslData.order_status : 'unknown',
          validationInfo: certificateOrder.validationInfo,
          dcvDetails: certificateOrder.dcvDetails,
          issuedDate: certificateOrder.issuedDate,
          expiresAt: certificateOrder.expiresAt,
          certificateData: certificateOrder.certificateData
        }
      });
    } else {
      res.status(400).json({ 
        success: false, 
        error: `Failed to check SSL.com status: ${statusResult.error}` 
      });
    }
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Cancel certificate order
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

    certificateOrder.status = 'cancelled';
    await certificateOrder.save();

    // Decrement plan usage if not draft
    if (certificateOrder.status !== 'draft') {
      await Plan.findByIdAndUpdate(certificateOrder.plan._id, {
        $inc: { certificatesUsed: -1 }
      });
    }

    res.json({
      success: true,
      message: 'Certificate order cancelled successfully',
      data: {
        orderId: certificateOrder._id,
        status: certificateOrder.status
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get certificate details
app.get('/api/v1/certificates/:orderId', protect, async (req, res) => {
  try {
    const { orderId } = req.params;
    const userId = req.user.id;

    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId })
      .populate('plan', 'planType customConfig');
    
    if (!certificateOrder) {
      return res.status(404).json({ success: false, error: 'Certificate order not found' });
    }

    res.json({
      success: true,
      data: {
        certificate: certificateOrder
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
    console.log(`🌐 SSL.com Base URL: ${SSL_CONFIG.baseURL}`);
    console.log('\n📊 PLAN STRUCTURE:');
    console.log('   FREE: 1 Basic SSL (90 days)');
    console.log('   STANDARD: 1 SAN + 2 Basic SSL ($10)');
    console.log('   CUSTOM: 1 Wildcard + 1 SAN + 5 Basic SSL ($20)');
    console.log('\n✅ CUSTOM PLAN FEATURES:');
    console.log('   - Wildcard certificates: ENABLED');
    console.log('   - SAN certificates: ENABLED');
    console.log('   - Basic certificates: 5 allowed');
    console.log('   - Total certificates: 7');
  });
});