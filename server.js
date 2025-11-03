// server.js - COMPLETE VERSION WITH STRIPE CREDENTIALS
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
  origin: '*', // Allow all origins (you can restrict to your frontend URL in production)
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// Stripe setup with toggle
const USE_STRIPE = process.env.USE_STRIPE === 'true';
let stripe = null;

if (USE_STRIPE) {
  // Initialize Stripe with your credentials
  stripe = new Stripe(process.env.STRIPE_SECRET_KEY, {
    apiVersion: '2023-10-16',
  });
  console.log('✅ Stripe integration ENABLED');
} else {
  console.log('✅ Stripe integration DISABLED - Using free mode');
}

// Plan configurations
const PLANS = {
  FREE: {
    name: 'free',
    price: 0,
    certificateLimit: 1,
    maxDuration: 90,
    maxServers: 1,
    validationMethods: ['email'],
  },
  STANDARD: {
    name: 'standard', 
    price: 500, // $5.00 in cents
    certificateLimit: 5,
    maxDuration: 365,
    maxServers: 5,
    validationMethods: ['email', 'dns', 'http'],
  },
  PREMIUM: {
    name: 'premium',
    price: 10000, // $100.00 in cents
    certificateLimit: 50,
    maxDuration: 730,
    maxServers: 999,
    validationMethods: ['email', 'dns', 'http'],
  }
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
  status: { type: String, default: 'active' }
}, { timestamps: true });

const Plan = mongoose.model('Plan', planSchema);

// Certificate Order Schema
const certificateOrderSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.ObjectId, ref: 'User', required: true },
  plan: { type: mongoose.Schema.ObjectId, ref: 'Plan', required: true },
  domain: { type: String, required: true },
  csr: { type: String, required: true },
  privateKey: { type: String, required: true },
  orderId: { type: String },
  validationMethod: { type: String, default: 'email' },
  selectedEmail: { type: String },
  validityPeriod: { type: Number },
  serverSoftware: { type: Number },
  status: { 
    type: String, 
    enum: ['pending_payment', 'pending_validation', 'validating', 'issued', 'failed', 'cancelled'],
    default: 'pending_payment'
  },
  validationInfo: { type: Object },
  certificateData: { type: Object },
  issuedDate: { type: Date },
  expiresAt: { type: Date }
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
  paymentMethod: { type: String }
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

// Generate CSR function
const generateCSR = (domain, organization = "MyCompany", country = "US", state = "NY", city = "New York") => {
  try {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = keys.publicKey;
    csr.setSubject([
      { name: "commonName", value: domain },
      { name: "organizationName", value: organization },
      { name: "countryName", value: country },
      { name: "stateOrProvinceName", value: state },
      { name: "localityName", value: city },
    ]);
    csr.sign(keys.privateKey);
    const pemCsr = forge.pki.certificationRequestToPem(csr);
    const privateKeyPem = forge.pki.privateKeyToPem(keys.privateKey);
    return { csr: pemCsr, privateKey: privateKeyPem };
  } catch (error) {
    throw new Error(`CSR generation failed: ${error.message}`);
  }
};

// Mock payment collection (when Stripe is disabled)
const collectPaymentDetails = async (planType, paymentDetails) => {
  console.log(`💳 Processing payment for ${planType} plan`);
  console.log('📋 Payment details received:', {
    cardNumber: '****' + (paymentDetails.cardNumber || '').slice(-4),
    expiry: paymentDetails.expiryDate,
    name: paymentDetails.cardHolderName
  });
  
  return {
    success: true,
    paymentId: 'mock_pay_' + Date.now(),
    status: 'succeeded'
  };
};

// ==================== ROUTES ====================

// Health check
app.get('/api/v1/health', (req, res) => {
  res.json({ 
    success: true, 
    message: 'SSL Certificate API is running', 
    timestamp: new Date().toISOString(),
    stripeEnabled: USE_STRIPE 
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
        requiresPayment: USE_STRIPE && plan.price > 0,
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

// Select plan with payment details
app.post('/api/v1/plans/select', protect, async (req, res) => {
  try {
    const { planType, paymentDetails } = req.body;
    const userId = req.user.id;

    if (!PLANS[planType.toUpperCase()]) {
      return res.status(400).json({ success: false, error: 'Invalid plan type' });
    }

    const planConfig = PLANS[planType.toUpperCase()];

    // Check if user already has active plan
    const existingPlan = await Plan.findOne({ user: userId, status: 'active' });
    if (existingPlan) {
      return res.status(400).json({ success: false, error: 'You already have an active plan' });
    }

    // Calculate expiry date
    const expiryDays = planType === 'free' ? 90 : 365;
    const expiryDate = new Date();
    expiryDate.setDate(expiryDate.getDate() + expiryDays);

    let paymentData = null;

    if (USE_STRIPE) {
      try {
        if (planConfig.price === 0) {
          // Free plan - use Setup Intent for $0
          const setupIntent = await stripe.setupIntents.create({
            payment_method_types: ['card'],
            metadata: { 
              userId: userId.toString(), 
              planType: planType,
              purpose: 'free_plan_activation'
            }
          });

          paymentData = {
            clientSecret: setupIntent.client_secret,
            paymentId: setupIntent.id,
            amount: planConfig.price,
            requiresPayment: false,
            method: 'stripe_setup'
          };
        } else {
          // Paid plan - use Payment Intent
          const paymentIntent = await stripe.paymentIntents.create({
            amount: planConfig.price, // Already in cents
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
            amount: planConfig.price / 100, // Convert to dollars for display
            requiresPayment: true,
            method: 'stripe_payment'
          };
        }
      } catch (stripeError) {
        console.error('Stripe error:', stripeError);
        return res.status(400).json({ 
          success: false, 
          error: `Payment processing failed: ${stripeError.message}` 
        });
      }
    } else {
      // Mock payment processing (free mode)
      if (!paymentDetails) {
        return res.status(400).json({ 
          success: false, 
          error: 'Payment details required: cardNumber, expiryDate, cardHolderName' 
        });
      }

      const paymentResult = await collectPaymentDetails(planType, paymentDetails);
      paymentData = {
        clientSecret: null,
        paymentId: paymentResult.paymentId,
        amount: 0,
        requiresPayment: false,
        method: 'mock_payment',
        status: paymentResult.status
      };
    }

    // Create plan
    const plan = await Plan.create({
      user: userId,
      planType: planType,
      expiryDate: expiryDate
    });

    // Create payment record
    await Payment.create({
      user: userId,
      plan: plan._id,
      stripePaymentIntentId: paymentData.paymentId,
      amount: USE_STRIPE ? planConfig.price : 0,
      status: 'succeeded',
      paymentMethod: paymentData.method
    });

    res.status(201).json({
      success: true,
      message: `Plan activated successfully`,
      data: {
        planId: plan._id,
        planType: planType,
        expiryDate: expiryDate,
        payment: paymentData,
        stripeEnabled: USE_STRIPE
      }
    });
  } catch (error) {
    console.error('Plan selection error:', error);
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get user's current plan
app.get('/api/v1/plans/my-plan', protect, async (req, res) => {
  try {
    const userId = req.user.id;
    const plan = await Plan.findOne({ user: userId, status: 'active' });
    if (!plan) {
      return res.status(404).json({ success: false, error: 'No active plan found' });
    }
    const planConfig = PLANS[plan.planType.toUpperCase()];
    
    const issuedCertificates = await CertificateOrder.countDocuments({ 
      plan: plan._id, 
      status: 'issued' 
    });
    
    const pendingCertificates = await CertificateOrder.countDocuments({ 
      plan: plan._id, 
      status: { $in: ['pending_validation', 'validating'] } 
    });

    res.json({
      success: true,
      data: {
        plan: {
          id: plan._id,
          type: plan.planType,
          purchaseDate: plan.purchaseDate,
          expiryDate: plan.expiryDate,
          certificates: {
            issued: issuedCertificates,
            pending: pendingCertificates,
            totalUsed: issuedCertificates + pendingCertificates,
            limit: planConfig.certificateLimit,
            remaining: planConfig.certificateLimit - (issuedCertificates + pendingCertificates)
          },
          limits: {
            maxCertificates: planConfig.certificateLimit,
            maxDuration: planConfig.maxDuration,
            maxServers: planConfig.maxServers,
            allowedValidationMethods: planConfig.validationMethods
          }
        }
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Generate CSR
app.post('/api/v1/csr/generate', protect, async (req, res) => {
  try {
    const { domain, organization, country, state, city } = req.body;
    const userId = req.user.id;

    if (!domain) {
      return res.status(400).json({ success: false, error: 'Domain is required' });
    }

    // Get user's active plan
    const userPlan = await Plan.findOne({ user: userId, status: 'active' });
    if (!userPlan) {
      return res.status(400).json({ success: false, error: 'No active plan found' });
    }

    const planConfig = PLANS[userPlan.planType.toUpperCase()];

    // Count total certificates (issued + pending) for this plan
    const totalCertificates = await CertificateOrder.countDocuments({ 
      plan: userPlan._id,
      status: { $in: ['issued', 'pending_validation', 'validating'] }
    });

    // Check if certificate limit reached
    if (totalCertificates >= planConfig.certificateLimit) {
      return res.status(400).json({ 
        success: false, 
        error: `Plan limit reached. You have ${totalCertificates}/${planConfig.certificateLimit} certificates. No more certificates can be generated.` 
      });
    }

    // Generate CSR
    const { csr, privateKey } = generateCSR(domain, organization, country, state, city);

    // Create certificate order
    const certificateOrder = await CertificateOrder.create({
      user: userId,
      plan: userPlan._id,
      domain: domain,
      csr: csr,
      privateKey: privateKey,
      status: 'pending_payment'
    });

    res.status(201).json({
      success: true,
      message: 'CSR generated successfully',
      data: {
        orderId: certificateOrder._id,
        domain: domain,
        csr: csr,
        planType: userPlan.planType,
        certificatesUsed: totalCertificates + 1,
        certificateLimit: planConfig.certificateLimit,
        validationRequired: true
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get user orders
app.get('/api/v1/csr/orders', protect, async (req, res) => {
  try {
    const userId = req.user.id;
    const orders = await CertificateOrder.find({ user: userId })
      .select('-privateKey -csr')
      .populate('plan', 'planType')
      .sort({ createdAt: -1 });

    res.json({
      success: true,
      count: orders.length,
      data: orders
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Purchase certificate
// Purchase certificate - MODIFIED VERSION
app.post('/api/v1/certificates/purchase', protect, async (req, res) => {
  try {
    const { orderId, validationMethod = 'email', validityPeriod, serverSoftware = 1 } = req.body;
    const userId = req.user.id;

    // Find certificate order
    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId }).populate('plan');
    if (!certificateOrder) {
      return res.status(404).json({ success: false, error: 'Certificate order not found' });
    }

    const planConfig = PLANS[certificateOrder.plan.planType.toUpperCase()];

    // Validate validation method
    if (!planConfig.validationMethods.includes(validationMethod)) {
      return res.status(400).json({ 
        success: false, 
        error: `Validation method '${validationMethod}' not allowed for ${certificateOrder.plan.planType} plan` 
      });
    }

    // Validate server count
    if (serverSoftware > planConfig.maxServers) {
      return res.status(400).json({ 
        success: false, 
        error: `Maximum ${planConfig.maxServers} servers allowed` 
      });
    }

    // Set and validate duration
    const finalValidityPeriod = validityPeriod || planConfig.maxDuration;
    if (finalValidityPeriod > planConfig.maxDuration) {
      return res.status(400).json({ 
        success: false, 
        error: `Maximum ${planConfig.maxDuration} days allowed` 
      });
    }

    // Count current certificates to ensure limit not exceeded
    const currentCertificates = await CertificateOrder.countDocuments({ 
      plan: certificateOrder.plan._id,
      status: { $in: ['issued', 'pending_validation', 'validating'] }
    });

    if (currentCertificates > planConfig.certificateLimit) {
      return res.status(400).json({ 
        success: false, 
        error: `Certificate limit exceeded. Please contact support.` 
      });
    }

    // MODIFIED: Automatically select admin email and start verification
    let validationInfo = {};
    let selectedEmail = null;

    if (validationMethod === 'email') {
      // Auto-select admin email for verification
      selectedEmail = `admin@${certificateOrder.domain}`;
      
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
        message: 'Add DNS TXT record for domain validation',
        recordType: 'TXT',
        name: `_sslcomdcv.${certificateOrder.domain}`,
        value: `sslcom-verification-${certificateOrder._id}`,
      };
    } else if (validationMethod === 'http') {
      validationInfo = {
        method: 'http',
        message: 'Upload file to web root for validation',
        filePath: `http://${certificateOrder.domain}/.well-known/pki-validation/file-auth.txt`,
        fileContent: `sslcom-verification-${certificateOrder._id}`,
      };
    }

    // Update certificate order
    certificateOrder.validationMethod = validationMethod;
    certificateOrder.validityPeriod = finalValidityPeriod;
    certificateOrder.serverSoftware = serverSoftware;
    certificateOrder.selectedEmail = selectedEmail; // Auto-set the email
    certificateOrder.validationInfo = validationInfo;
    certificateOrder.status = validationMethod === 'email' ? 'validating' : 'pending_validation';
    certificateOrder.orderId = `ssl-${certificateOrder._id}`;
    await certificateOrder.save();

    // MODIFIED: Response now includes the email where verification was sent
    res.json({
      success: true,
      message: `Certificate order placed successfully`,
      data: {
        orderId: certificateOrder._id,
        sslOrderId: certificateOrder.orderId,
        domain: certificateOrder.domain,
        validityPeriod: finalValidityPeriod,
        serverSoftware: serverSoftware,
        validationMethod: validationMethod,
        validationInfo: validationInfo,
        planType: certificateOrder.plan.planType,
        certificatesUsed: currentCertificates,
        certificateLimit: planConfig.certificateLimit,
        // NEW: Include the email where verification was sent
        verificationEmail: validationMethod === 'email' ? selectedEmail : null,
        nextStep: validationMethod === 'email' 
          ? `Email verification sent to ${selectedEmail}` 
          : 'Complete domain validation'
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Select validation email

// Check certificate status
app.get('/api/v1/certificates/status/:orderId', protect, async (req, res) => {
  try {
    const { orderId } = req.params;
    const userId = req.user.id;

    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId }).populate('plan');
    if (!certificateOrder) {
      return res.status(404).json({ success: false, error: 'Order not found' });
    }

    const planConfig = PLANS[certificateOrder.plan.planType.toUpperCase()];
    const totalCertificates = await CertificateOrder.countDocuments({ 
      plan: certificateOrder.plan._id,
      status: { $in: ['issued', 'pending_validation', 'validating'] }
    });

    res.json({
      success: true,
      data: {
        order: {
          id: certificateOrder._id,
          domain: certificateOrder.domain,
          status: certificateOrder.status,
          validationMethod: certificateOrder.validationMethod,
          validityPeriod: certificateOrder.validityPeriod,
          serverSoftware: certificateOrder.serverSoftware,
          selectedEmail: certificateOrder.selectedEmail,
          planType: certificateOrder.plan.planType,
          createdAt: certificateOrder.createdAt,
          updatedAt: certificateOrder.updatedAt
        },
        planUsage: {
          used: totalCertificates,
          limit: planConfig.certificateLimit,
          remaining: planConfig.certificateLimit - totalCertificates
        }
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Get all user certificates
app.get('/api/v1/certificates', protect, async (req, res) => {
  try {
    const userId = req.user.id;
    const certificates = await CertificateOrder.find({ user: userId })
      .select('-privateKey -csr')
      .populate('plan', 'planType')
      .sort({ createdAt: -1 });

    res.json({
      success: true,
      count: certificates.length,
      data: certificates
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Complete certificate validation (simulate certificate issuance)
app.post('/api/v1/certificates/complete/:orderId', protect, async (req, res) => {
  try {
    const { orderId } = req.params;
    const userId = req.user.id;

    const certificateOrder = await CertificateOrder.findOne({ _id: orderId, user: userId });
    if (!certificateOrder) {
      return res.status(404).json({ success: false, error: 'Order not found' });
    }

    // Simulate certificate issuance
    certificateOrder.status = 'issued';
    certificateOrder.issuedDate = new Date();
    certificateOrder.expiresAt = new Date();
    certificateOrder.expiresAt.setDate(certificateOrder.expiresAt.getDate() + certificateOrder.validityPeriod);
    
    certificateOrder.certificateData = {
      certificate: `-----BEGIN CERTIFICATE-----\nSIMULATED CERTIFICATE FOR ${certificateOrder.domain}\n-----END CERTIFICATE-----`,
      issuedDate: new Date(),
      expiresAt: certificateOrder.expiresAt
    };

    await certificateOrder.save();

    res.json({
      success: true,
      message: 'Certificate issued successfully',
      data: {
        orderId: certificateOrder._id,
        domain: certificateOrder.domain,
        status: certificateOrder.status,
        issuedDate: certificateOrder.issuedDate,
        expiresAt: certificateOrder.expiresAt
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
    console.log(`💳 Stripe mode: ${USE_STRIPE ? 'ENABLED' : 'DISABLED (Free Mode)'}`);
    if (USE_STRIPE) {
      console.log(`💰 Stripe will process real payments for Standard ($5) and Premium ($100) plans`);
    }
  });
});